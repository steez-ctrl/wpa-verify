#!/usr/bin/env python3
"""
wpa_tui.py - A zero-dependency terminal UI (curses) for WPA/WPA2 cracking.

Two engines, one interface:
  * python  - a built-in pure-Python CPU engine (runs anywhere Python 3 does)
  * hashcat - shells out to a local hashcat (-m 22000) if it's installed

Features:
  * Drag a .22000 OR a raw .pcap/.pcapng capture onto the terminal (or
    type/browse a path). Captures are converted with hcxpcapngtool, and if
    several networks are present the strongest handshake is auto-picked.
  * Target-intel panel: SSID, BSSID/client (+ hardware vendor), cipher/AKM,
    channel, RSSI and handshake type (EAPOL message-pair or PMKID).
  * Pick a wordlist from the ones installed on this machine (Ctrl-O), or
    browse the filesystem. Gzipped lists (rockyou.txt.gz) are auto-extracted.
  * Live progress with a real percentage and ETA for both engines.

    python3 wpa_tui.py                 # empty form
    python3 wpa_tui.py capture.22000   # pre-fill the hash file

Keys:
    Up / Down / Tab   move between fields        Space   toggle a choice field
    Left / Right      edit cursor                Ctrl-O  browse / pick a file
    Enter             start (or START button)    Esc     stop a run, or QUIT when idle
    Ctrl-Q            quit from anywhere (even while typing)   Ctrl-C  quit

For authorized security testing and education only.
"""
import binascii
import curses
import glob
import gzip
import hashlib
import hmac
import itertools
import json
import multiprocessing as mp
import os
import queue
import random
import select
import shutil
import signal
import subprocess
import tempfile
import termios
import threading
import time

HASHCAT = shutil.which("hashcat")
HCXTOOL = shutil.which("hcxpcapngtool")
CACHE_DIR = os.path.expanduser("~/.cache/wpa-verify")
CAPTURE_EXTS = (".pcapng", ".pcap", ".cap", ".pcapng.gz", ".pcap.gz", ".cap.gz")


def is_capture(path):
    p = path.lower()
    return p.endswith(CAPTURE_EXTS)


# ---------------------------------------------------------------------------
# WPA2 engine (pure Python, CPU-only, multiprocessing)
#
#   PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)
#   PTK = PRF-512(PMK, "Pairwise key expansion", macs || nonces)
#   KCK = PTK[0:16];  MIC = HMAC-SHA1(KCK, eapol)[0:16]   # WPA2 (kd ver 2)
# ---------------------------------------------------------------------------
CHARSETS = {
    "d": "0123456789",
    "l": "abcdefghijklmnopqrstuvwxyz",
    "u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "s": " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
}
CHARSETS["a"] = CHARSETS["l"] + CHARSETS["u"] + CHARSETS["d"] + CHARSETS["s"]

# Filled in each worker process by _init so we don't re-pickle per candidate.
_HS = None


def _hashline_kind(line):
    u = line[:6].upper()
    return "EAPOL" if u == "WPA*02" else ("PMKID" if u == "WPA*01" else None)


def _rank(line):
    """Higher = better target. EAPOL beats PMKID; authorised pairs beat others."""
    k = _hashline_kind(line)
    if k == "EAPOL":
        f = line.split("*")
        mp = f[8][:2] if len(f) > 8 else "00"
        prio = {"02": 6, "00": 5, "01": 5, "03": 4, "04": 4}.get(mp, 4)
        return (3, prio)
    if k == "PMKID":
        return (2, 5)
    return (0, 0)


def parse_hash_file(path):
    """Return the single best crackable target in a .22000 file, with intel."""
    best = None
    best_rank = (-1, -1)
    nets, pmkid_seen, eapol_seen = set(), False, False
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                line = raw.strip()
                k = _hashline_kind(line)
                if not k:
                    continue
                f = line.split("*")
                if len(f) < 6 or (k == "EAPOL" and len(f) < 8):
                    continue
                nets.add(f[3].lower())
                if k == "PMKID":
                    pmkid_seen = True
                else:
                    eapol_seen = True
                r = _rank(line)
                if r > best_rank:
                    best_rank, best = r, (k, f)
    except OSError:
        return None
    if not best:
        return None
    k, f = best
    hs = {
        "type": k,
        "mac_ap": binascii.unhexlify(f[3]),
        "mac_sta": binascii.unhexlify(f[4]),
        "ssid": binascii.unhexlify(f[5]).decode("utf-8", "replace"),
        "ssid_bytes": binascii.unhexlify(f[5]),
        "pmkid_available": pmkid_seen,
        "eapol_available": eapol_seen,
        "networks": len(nets),
    }
    if k == "EAPOL":
        eapol = binascii.unhexlify(f[7])
        mp = f[8][:2] if len(f) > 8 else "00"
        hs.update(mic=binascii.unhexlify(f[2]), anonce=binascii.unhexlify(f[6]),
                  eapol=eapol, snonce=eapol[17:17 + 32], kd_version=eapol[6] & 0x07,
                  msgpair=mp)
    else:
        hs.update(pmkid=binascii.unhexlify(f[2]), kd_version=2)
    return hs


def parse_22000(path):
    """Back-compat: only an EAPOL handshake the pure-Python engine can crack."""
    hs = parse_hash_file(path)
    return hs if hs and hs.get("type") == "EAPOL" else None


def prf512(pmk, data):
    out = b""
    i = 0
    label = b"Pairwise key expansion"
    while len(out) < 64:
        out += hmac.new(pmk, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:64]


def _init(hs):
    global _HS
    _HS = hs
    _HS["b_data"] = (min(hs["mac_ap"], hs["mac_sta"]) + max(hs["mac_ap"], hs["mac_sta"]) +
                     min(hs["anonce"], hs["snonce"]) + max(hs["anonce"], hs["snonce"]))
    _HS["md5"] = hs["kd_version"] == 1


def _check(cand):
    hs = _HS
    try:
        pmk = hashlib.pbkdf2_hmac("sha1", cand.encode("utf-8"), hs["ssid_bytes"], 4096, 32)
    except Exception:
        return None
    kck = prf512(pmk, hs["b_data"])[:16]
    algo = hashlib.md5 if hs["md5"] else hashlib.sha1
    if hmac.new(kck, hs["eapol"], algo).digest()[:16] == hs["mic"]:
        return cand
    return None


def mask_candidates(mask):
    """Expand a hashcat-style mask into an iterator of candidate strings."""
    pools = []
    i = 0
    while i < len(mask):
        c = mask[i]
        if c == "?" and i + 1 < len(mask):
            nxt = mask[i + 1]
            if nxt in CHARSETS:
                pools.append(CHARSETS[nxt])
            elif nxt == "?":
                pools.append("?")
            else:
                pools.append(nxt)
            i += 2
        else:
            pools.append(c)
            i += 1
    for combo in itertools.product(*pools):
        yield "".join(combo)


def wordlist_candidates(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            yield line.rstrip("\n")

BANNER_BIG = [
    "██╗    ██╗██████╗  █████╗   ██╗   ██╗███████╗██████╗ ██╗███████╗██╗   ██╗",
    "██║    ██║██╔══██╗██╔══██╗  ██║   ██║██╔════╝██╔══██╗██║██╔════╝╚██╗ ██╔╝",
    "██║ █╗ ██║██████╔╝███████║  ██║   ██║█████╗  ██████╔╝██║█████╗   ╚████╔╝ ",
    "██║███╗██║██╔═══╝ ██╔══██║  ╚██╗ ██╔╝██╔══╝  ██╔══██╗██║██╔══╝    ╚██╔╝  ",
    "╚███╔███╔╝██║     ██║  ██║   ╚████╔╝ ███████╗██║  ██║██║██║        ██║   ",
    " ╚══╝╚══╝ ╚═╝     ╚═╝  ╚═╝    ╚═══╝  ╚══════╝╚═╝  ╚═╝╚═╝╚═╝        ╚═╝   ",
]
BANNER_SMALL = [
    "░█░█░█▀█░█▀█░░░█░█░█▀▀░█▀▄░▀█▀░█▀▀░█░█",
    "░█▄█░█▀▀░█▀█░░░▀▄▀░█▀▀░█▀▄░░█░░█▀▀░░█░",
    "░▀░▀░▀░░░▀░▀░░░░▀░░▀▀▀░▀░▀░▀▀▀░▀░░░░▀░",
]
TAGLINE = "// wpa2 handshake cracker // pbkdf2·prf-512·hmac // authorized use only"

# Field indices.
F_ENGINE, F_FILE, F_MODE, F_VALUE, F_RULES, F_PROCS, F_START = range(7)
N_FIELDS = 7


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def clean_path(s):
    """Normalise a path that may have arrived via terminal drag-and-drop."""
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1]
    if s.startswith("file://"):
        s = s[7:]
    s = s.replace("\\ ", " ").replace("\\~", "~").replace("\\\\", "\\")
    return os.path.expanduser(s.strip())


def human_size(n):
    n = float(n)
    for u in ("B", "K", "M", "G", "T"):
        if n < 1024:
            return f"{n:.0f}{u}" if u == "B" else f"{n:.1f}{u}"
        n /= 1024
    return f"{n:.1f}P"


# OUI -> hardware vendor, for a little extra target intel.
VENDOR_DBS = ("/usr/share/nmap/nmap-mac-prefixes",
              "/usr/share/ieee-data/oui.txt",
              "/var/lib/ieee-data/oui.txt")
_vendor_cache = {}


def lookup_vendor(mac_bytes):
    if not mac_bytes or len(mac_bytes) < 3:
        return None
    prefix = mac_bytes[:3].hex().upper()
    if prefix in _vendor_cache:
        return _vendor_cache[prefix]
    vendor = None
    for path in VENDOR_DBS:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if len(line) < 7 or line[:6].upper() != prefix:
                        continue
                    if line[6] in " \t":                 # nmap: "AABBCC Vendor"
                        vendor = line[6:].strip()
                    elif "(base 16)" in line:            # ieee oui.txt
                        vendor = line.split("(base 16)")[-1].strip()
                    if vendor:
                        break
        except OSError:
            continue
        if vendor:
            break
    _vendor_cache[prefix] = vendor
    return vendor


def enrich(hs):
    """Attach vendor names so the target panel can show them."""
    if hs:
        hs["ap_vendor"] = lookup_vendor(hs.get("mac_ap"))
        hs["sta_vendor"] = lookup_vendor(hs.get("mac_sta"))
    return hs


def fmt_eta(sec):
    if sec is None or sec != sec or sec in (float("inf"), float("-inf")) or sec < 0:
        return "--"
    sec = int(sec)
    h, m, s = sec // 3600, (sec % 3600) // 60, sec % 60
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def count_lines(path):
    try:
        opener = gzip.open if path.endswith(".gz") else open
        n = 0
        with opener(path, "rb") as fh:
            while True:
                buf = fh.read(1 << 20)
                if not buf:
                    break
                n += buf.count(b"\n")
        return n
    except Exception:
        return None


def mask_total(mask):
    total = 1
    i = 0
    while i < len(mask):
        c = mask[i]
        if c == "?" and i + 1 < len(mask):
            nxt = mask[i + 1]
            if nxt in CHARSETS:
                total *= len(CHARSETS[nxt])
            i += 2
        else:
            i += 1
    return total


def ensure_plain_wordlist(path, status_cb):
    """hashcat and our reader both need plaintext; decompress .gz on demand."""
    if not path.endswith(".gz"):
        return path
    os.makedirs(CACHE_DIR, exist_ok=True)
    dest = os.path.join(CACHE_DIR, os.path.basename(path)[:-3])
    if os.path.isfile(dest) and os.path.getsize(dest) > 0:
        return dest
    status_cb(f"decompressing {os.path.basename(path)} (one-time)...")
    tmp = dest + ".part"
    with gzip.open(path, "rb") as src, open(tmp, "wb") as out:
        shutil.copyfileobj(src, out, 1 << 20)
    os.replace(tmp, dest)
    return dest


def discover_wordlists():
    """Return [(path, size)] of plausible password wordlists on this box."""
    found, seen = [], set()

    def add(p):
        rp = os.path.realpath(p)
        if rp in seen or not os.path.isfile(rp):
            return
        seen.add(rp)
        try:
            found.append((rp, os.path.getsize(rp)))
        except OSError:
            pass

    for p in ("/usr/share/wordlists/rockyou.txt",
              "/usr/share/wordlists/rockyou.txt.gz"):
        add(p)
    patterns = (
        "/usr/share/wordlists/*.txt",
        "/usr/share/wordlists/*.lst",
        "/usr/share/seclists/Passwords/*.txt",
        "/usr/share/seclists/Passwords/Common-Credentials/*.txt",
        "/usr/share/seclists/Passwords/WiFi-WPA/*.txt",
        "/usr/share/seclists/Passwords/Leaked-Databases/*.txt",
    )
    for pat in patterns:
        for p in sorted(glob.glob(pat)):
            add(p)
    return found


RULES_DIRS = ("/usr/share/hashcat/rules", "/usr/share/doc/hashcat/rules")


def discover_rules():
    """Return [(path, rule_count)] of installed hashcat rule files."""
    out, seen = [], set()
    for d in RULES_DIRS:
        for p in sorted(glob.glob(os.path.join(d, "*.rule"))):
            rp = os.path.realpath(p)
            if rp in seen:
                continue
            seen.add(rp)
            try:
                with open(rp, "rb") as fh:
                    n = sum(1 for ln in fh if ln.strip() and not ln.startswith(b"#"))
            except OSError:
                n = 0
            out.append((rp, n))
    return out


def _csv_intel(csv_path, mac_ap_hex):
    """Pull channel/RSSI/cipher/AKM/country for one BSSID from hcx --csv.

    Tab-separated columns:
      0 date  1 time  2 MAC_AP  3 ESSID  4 ENC  5 CIPHER  6 AKM
      7 COUNTRY  8 CHANNEL  9 RSSI  10+ GPS/fix data
    """
    want = mac_ap_hex.lower()
    info = {}
    try:
        with open(csv_path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if "\t" not in line:
                    continue
                p = line.rstrip("\n").split("\t")
                if len(p) < 10 or p[2].lower().replace(":", "") != want:
                    continue
                clean = lambda s: s.strip().strip("[]")
                cipher, akm, country = clean(p[5]), clean(p[6]), clean(p[7])
                if cipher:
                    info["cipher"] = cipher
                if akm:
                    info["akm"] = akm
                if country.isalpha() and len(country) <= 3:
                    info["country"] = country
                try:
                    ch = int(p[8])
                    if 1 <= ch <= 200:
                        info["channel"] = ch
                except ValueError:
                    pass
                try:
                    rs = int(p[9])
                    if -100 <= rs <= 0:
                        info["rssi"] = rs
                except ValueError:
                    pass
                break
    except OSError:
        pass
    return info


def _dev_intel(dev_path, mac_ap_hex):
    """Best-effort device manufacturer/model for one BSSID from -D output."""
    want = mac_ap_hex.lower()
    try:
        with open(dev_path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                low = line.lower().replace(":", "").replace("-", "")
                if want not in low:
                    continue
                parts = line.split()
                # MAC MANUFACTURER MODELNAME SERIAL DEVICENAME UUID ESSID
                bits = [b for b in parts[1:5] if b and b not in ("-", "0")
                        and not all(c in "0123456789abcdefABCDEF" for c in b)]
                if bits:
                    return {"device": " ".join(bits[:2])}
    except OSError:
        pass
    return {}


def _best_bssid(hash_path):
    best, best_rank = None, (-1, -1)
    try:
        with open(hash_path, "r", encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                line = raw.strip()
                if not _hashline_kind(line):
                    continue
                f = line.split("*")
                if len(f) < 6:
                    continue
                r = _rank(line)
                if r > best_rank:
                    best_rank, best = r, f[3].lower()
    except OSError:
        pass
    return best


def convert_capture(path, log):
    """Run hcxpcapngtool on a raw capture; return (target_22000, info, error)."""
    if not HCXTOOL:
        return None, {}, "hcxpcapngtool not installed (needed for .pcap/.pcapng)"
    os.makedirs(CACHE_DIR, exist_ok=True)
    stem = os.path.join(CACHE_DIR, "cap_" + os.path.basename(path).replace("*", "_"))
    out, csv, dev = stem + ".22000", stem + ".csv", stem + ".dev"
    target = stem + ".target.22000"
    # reuse a fresh conversion if the source hasn't changed
    fresh = (os.path.isfile(target) and os.path.getsize(target) > 0 and
             os.path.getmtime(target) >= os.path.getmtime(path))
    if not fresh:
        log(f"= converting capture {os.path.basename(path)} ...")
        cmd = [HCXTOOL, "-o", out, "--csv=" + csv, "-D", dev, path]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        except Exception as exc:  # noqa: BLE001
            return None, {}, f"hcxpcapngtool failed: {exc}"
        if not os.path.isfile(out) or os.path.getsize(out) == 0:
            hint = "no EAPOL handshake or PMKID in this capture"
            for ln in (r.stderr or "").splitlines()[-3:]:
                if ln.strip():
                    hint = ln.strip()
            return None, {}, hint
        # auto-pick the single best network and keep only its hash lines
        bssid = _best_bssid(out)
        with open(out, "r", encoding="utf-8", errors="ignore") as src, \
                open(target, "w", encoding="utf-8") as dst:
            kept = 0
            for line in src:
                f = line.strip().split("*")
                if len(f) >= 4 and f[3].lower() == bssid:
                    dst.write(line)
                    kept += 1
        for summ in (r.stdout or "").splitlines():
            s = summ.strip()
            if any(t in s for t in ("EAPOL M", "PMKID", "ESSID", "handshake",
                                    "hashes written", "networks")):
                log("  " + s[:80])
    bssid = _best_bssid(target)
    info = {}
    if bssid:
        info.update(_csv_intel(csv, bssid))
        info.update(_dev_intel(dev, bssid))
    return target, info, None


# ---------------------------------------------------------------------------
# Cracking workers (run in a background thread, stream events over a queue)
# ---------------------------------------------------------------------------
def python_worker(params, out_q, stop_event):
    status = lambda m: out_q.put(("status", m))
    path = params["file"]
    if not os.path.isfile(path):
        out_q.put(("error", f"File not found: {path}"))
        return
    hs = parse_hash_file(path)
    if not hs:
        out_q.put(("error", "No WPA*02 / PMKID hash found in file."))
        return
    if hs.get("type") != "EAPOL":
        out_q.put(("error", "target is PMKID-only - the python engine needs an "
                            "EAPOL handshake; switch Engine to hashcat (Space)."))
        return
    out_q.put(("handshake", enrich(hs)))

    total = None
    if params["mode"] == "wordlist":
        wl = params["value"]
        if not os.path.isfile(wl):
            out_q.put(("error", f"Wordlist not found: {wl}"))
            return
        wl = ensure_plain_wordlist(wl, status)
        status("counting candidates...")
        total = count_lines(wl)
        cands = wordlist_candidates(wl)
    else:
        if not params["value"]:
            out_q.put(("error", "Mask is empty."))
            return
        total = mask_total(params["value"])
        cands = mask_candidates(params["value"])
    status(None)

    procs = params["procs"]
    start = time.time()
    count = 0
    found = None
    last_emit = 0.0
    try:
        with mp.Pool(procs, initializer=_init, initargs=(hs,)) as pool:
            for result in pool.imap_unordered(_check, cands, chunksize=256):
                count += 1
                if result is not None:
                    found = result
                    break
                if stop_event.is_set():
                    break
                now = time.time()
                if now - last_emit >= 0.15:
                    last_emit = now
                    el = now - start
                    rate = count / el if el else 0
                    eta = (total - count) / rate if (total and rate) else None
                    out_q.put(("progress", {"count": count, "total": total,
                                            "rate": rate, "elapsed": el, "eta": eta}))
            pool.terminate()
    except Exception as exc:  # noqa: BLE001 - surface engine errors to the UI
        out_q.put(("error", f"{type(exc).__name__}: {exc}"))
        return

    el = time.time() - start
    if found is not None:
        out_q.put(("cracked", (found, count, el)))
    elif stop_event.is_set():
        out_q.put(("stopped", (count, el)))
    else:
        out_q.put(("exhausted", (count, el)))


def hashcat_worker(params, out_q, stop_event):
    status = lambda m: out_q.put(("status", m))
    path = params["file"]
    if not os.path.isfile(path):
        out_q.put(("error", f"File not found: {path}"))
        return
    hs = parse_hash_file(path)
    if hs:
        out_q.put(("handshake", enrich(hs)))

    if params["mode"] == "wordlist":
        wl = params["value"]
        if not os.path.isfile(wl):
            out_q.put(("error", f"Wordlist not found: {wl}"))
            return
        wl = ensure_plain_wordlist(wl, status)
        attack_args = ["-a", "0"]
        if params.get("rules"):
            attack_args += ["-r", params["rules"]]
            status(f"applying rules: {os.path.basename(params['rules'])}")
        attack_args += [path, wl]
    else:
        if not params["value"]:
            out_q.put(("error", "Mask is empty."))
            return
        attack_args = ["-a", "3", path, params["value"]]

    os.makedirs(CACHE_DIR, exist_ok=True)
    fd, outfile = tempfile.mkstemp(prefix="hc_", suffix=".out", dir=CACHE_DIR)
    os.close(fd)
    cmd = [HASHCAT, "-m", "22000", "--status", "--status-json",
           "--status-timer", "1", "--potfile-disable", "--force",
           "-o", outfile, "--outfile-format", "2"] + attack_args

    status("starting hashcat (this can take a while with large rule sets)...")
    start = time.time()
    last_count = last_t = None
    tail = []          # recent non-JSON output, for error reporting
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True,
                                 bufsize=1, start_new_session=True)
    except Exception as exc:  # noqa: BLE001
        out_q.put(("error", f"could not launch hashcat: {exc}"))
        return
    out_q.put(("pid", proc.pid))   # let the UI kill this group on quit

    def kill():
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass

    while True:
        if stop_event.is_set():
            kill()
            break
        rlist, _, _ = select.select([proc.stdout], [], [], 0.3)
        if rlist:
            line = proc.stdout.readline()
            if line == "":
                if proc.poll() is not None:
                    break
                continue
            line = line.strip()
            if not line.startswith("{"):
                if line:
                    tail.append(line)
                    del tail[:-8]
                    low = line.lower()
                    if any(w in low for w in ("dictionary cache", "generating",
                            "building", "counting", "sorting", "autotune",
                            "self-test", "initializing", "comparing", "removing")):
                        status(line.rstrip(".")[:70])
                continue
            try:
                st = json.loads(line)
            except json.JSONDecodeError:
                continue
            prog = st.get("progress") or [0, 0]
            count, total = prog[0], (prog[1] or None)
            now = time.time()
            rate = 0
            if last_count is not None and now > last_t:
                rate = (count - last_count) / (now - last_t)
            if not rate:
                rate = sum(d.get("speed", 0) for d in st.get("devices", []))
            last_count, last_t = count, now
            est = st.get("estimated_stop")
            eta = (est - now) if est else ((total - count) / rate if (total and rate) else None)
            out_q.put(("progress", {"count": count, "total": total, "rate": rate,
                                    "elapsed": now - start, "eta": eta}))
            status(None)
        elif proc.poll() is not None:
            break

    try:
        proc.wait(timeout=2)
    except Exception:  # noqa: BLE001
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001
            pass

    key = None
    try:
        with open(outfile, "r", encoding="utf-8", errors="ignore") as fh:
            for ln in fh:
                if ln.strip():
                    key = ln.rstrip("\n")
                    break
    except OSError:
        pass
    try:
        os.remove(outfile)
    except OSError:
        pass

    el = time.time() - start
    rc = proc.returncode
    if key is not None:
        out_q.put(("cracked", (key, last_count or 0, el)))
    elif stop_event.is_set():
        out_q.put(("stopped", (last_count or 0, el)))
    elif rc in (0, 1):                       # 0 = done, 1 = exhausted (no match)
        out_q.put(("exhausted", (last_count or 0, el)))
    else:                                    # 255 etc. = a real hashcat error
        keys = ("Already an instance", "No such file", "No hashes loaded",
                "Not enough", "Token", "Separator", "rror", "Not a valid")
        msg = next((l for l in reversed(tail) if any(k in l for k in keys)),
                   tail[-1] if tail else f"hashcat exited with code {rc}")
        out_q.put(("error", f"hashcat: {msg}"))


# ---------------------------------------------------------------------------
# Form field model
# ---------------------------------------------------------------------------
class Field:
    def __init__(self, value="", numeric=False):
        self.value = value
        self.cursor = len(value)
        self.numeric = numeric

    def insert(self, ch):
        if self.numeric and not ch.isdigit():
            return
        self.value = self.value[:self.cursor] + ch + self.value[self.cursor:]
        self.cursor += 1

    def set(self, value):
        self.value = value
        self.cursor = len(value)

    def backspace(self):
        if self.cursor > 0:
            self.value = self.value[:self.cursor - 1] + self.value[self.cursor:]
            self.cursor -= 1

    def delete(self):
        self.value = self.value[:self.cursor] + self.value[self.cursor + 1:]

    def move(self, d):
        self.cursor = max(0, min(len(self.value), self.cursor + d))


class App:
    def __init__(self, prefill_file=""):
        self.fields = {
            F_FILE: Field(prefill_file),
            F_VALUE: Field(""),
            F_PROCS: Field(str(mp.cpu_count()), numeric=True),
        }
        # hashcat's optimized CPU kernel beats pure Python for PBKDF2, so
        # prefer it when installed (this box is CPU-only - no usable GPU).
        self.engine = "hashcat" if HASHCAT else "python"
        self.mode = "wordlist"
        self.rules_path = None     # optional hashcat rule file
        self.last_dir = os.path.expanduser("~")   # remembered browse folder
        self.focus = F_FILE
        self.log = []
        self.hs = None            # handshake shown while cracking
        self.hs_preview = None    # handshake parsed from the file field
        self.preview_path = None
        self.hash_path = None     # resolved .22000 to crack (may be converted)
        self.extra_info = {}      # channel/rssi/cipher/device from a capture
        self.progress = None
        self.status_msg = None
        self.result = None
        self.running = False
        self.thread = None
        self.stop_event = None
        self.hc_pid = None        # pid of a running hashcat, for fast kill on quit
        self.out_q = queue.Queue()
        self.overlay = None       # file/wordlist picker state
        self.add_log("= ready. authorized testing only.")
        if HASHCAT:
            self.add_log(f"= hashcat found ({HASHCAT}) - using it (CPU kernel).")
        else:
            self.add_log("= hashcat not found - python engine only.")
        self.add_log(f"= {mp.cpu_count()} logical CPU(s) detected.")

    # ---- logging -------------------------------------------------------
    def add_log(self, line):
        self.log.append(line)
        self.log = self.log[-200:]

    # ---- auto-read the dropped/typed hash file -------------------------
    def refresh_preview(self):
        if self.running:
            return
        raw = self.fields[F_FILE].value
        cleaned = clean_path(raw)
        # Re-normalise a drag-dropped path in place (strip quotes/escapes).
        if cleaned != raw and os.path.isfile(cleaned):
            self.fields[F_FILE].set(cleaned)
        if cleaned == self.preview_path:
            return
        self.preview_path = cleaned
        self.hs_preview = None
        self.hash_path = None
        self.extra_info = {}
        if not cleaned or not os.path.isfile(cleaned):
            return
        if is_capture(cleaned):
            hp, info, err = convert_capture(cleaned, self.add_log)
            if err:
                self.add_log(f"! {err}")
                return
            self.hash_path, self.extra_info = hp, info
        else:
            if os.path.getsize(cleaned) > 5 * 1024 * 1024:
                self.add_log(f"! {os.path.basename(cleaned)} is large; not auto-parsing.")
                return
            self.hash_path = cleaned
        try:
            hs = enrich(parse_hash_file(self.hash_path))
        except Exception:  # noqa: BLE001
            hs = None
        if hs:
            hs.update(self.extra_info)
            self.hs_preview = hs
            vend = f" [{hs['ap_vendor']}]" if hs.get("ap_vendor") else ""
            extra = f" via {hs['type']}" if hs.get("networks", 1) else ""
            if hs.get("networks", 1) > 1:
                extra += f" (best of {hs['networks']} networks)"
            self.add_log(f"= locked target '{hs['ssid']}'{vend}{extra}")
        else:
            self.add_log("! no WPA*02 / PMKID hash in that file.")

    # ---- run control ---------------------------------------------------
    def start(self):
        if self.running:
            return
        if not clean_path(self.fields[F_FILE].value):
            self.add_log("! choose a .22000 or .pcap file first (Ctrl-O to browse).")
            return
        self.refresh_preview()          # ensures captures are converted
        path = self.hash_path
        if not path:
            self.add_log("! no crackable handshake loaded.")
            return
        if self.engine == "hashcat" and not HASHCAT:
            self.add_log("! hashcat is not installed.")
            return
        value = (clean_path(self.fields[F_VALUE].value) if self.mode == "wordlist"
                 else self.fields[F_VALUE].value.strip())
        # validate the attack input up front, before announcing "starting"
        if self.mode == "wordlist":
            if not value:
                self.add_log("! pick a wordlist first - press ^O on the Wordlist field.")
                return
            if not os.path.isfile(value):
                self.add_log(f"! wordlist not found: {value}")
                return
        else:
            if not value:
                self.add_log("! enter a mask first, e.g. Summer?d?d?d?d")
                return
        params = {
            "file": path,
            "mode": self.mode,
            "value": value,
            "procs": max(1, int(self.fields[F_PROCS].value or "1")),
            "rules": self.rules_path if (self.mode == "wordlist"
                                         and self.engine == "hashcat") else None,
        }
        self.result = None
        self.progress = None
        self.status_msg = None
        self.hs = None
        self.hc_pid = None
        self.running = True
        self.stop_event = threading.Event()
        self.add_log(f"> {self.engine} {self.mode} attack starting...")
        worker = hashcat_worker if self.engine == "hashcat" else python_worker
        self.thread = threading.Thread(
            target=worker, args=(params, self.out_q, self.stop_event), daemon=True)
        self.thread.start()

    def stop(self):
        if self.running and self.stop_event:
            self.stop_event.set()
            self.add_log("> stop requested...")

    def drain_events(self):
        try:
            while True:
                kind, data = self.out_q.get_nowait()
                self.handle_event(kind, data)
        except queue.Empty:
            pass

    def handle_event(self, kind, data):
        if kind == "handshake":
            if self.extra_info:
                data.update(self.extra_info)
            self.hs = data
            self.add_log(f"= attacking '{data['ssid']}'  ({data.get('type', 'EAPOL')})")
        elif kind == "pid":
            self.hc_pid = data
        elif kind == "status":
            self.status_msg = data
            if data:
                self.add_log(f"  {data}")
        elif kind == "progress":
            self.progress = data
        elif kind == "cracked":
            found, count, el = data
            self.result = ("cracked", data)
            self.running = False
            self.hc_pid = None
            self.add_log(f"+ CRACKED in {el:.1f}s")
        elif kind == "exhausted":
            count, el = data
            self.result = ("exhausted", data)
            self.running = False
            self.hc_pid = None
            self.add_log(f"- exhausted, no match ({el:.1f}s)")
        elif kind == "stopped":
            count, el = data
            self.result = ("stopped", data)
            self.running = False
            self.hc_pid = None
            self.add_log(f"- stopped ({el:.1f}s)")
        elif kind == "error":
            self.result = ("error", data)
            self.running = False
            self.hc_pid = None
            self.add_log(f"! {data}")

    # ---- picker overlay ------------------------------------------------
    def open_picker(self):
        if self.focus == F_FILE:
            # start where the current path points, else the last folder browsed,
            # else the user's home folder (so captures on the Desktop are near).
            base = os.path.dirname(clean_path(self.fields[F_FILE].value))
            if not (base and os.path.isdir(base)):
                base = self.last_dir if os.path.isdir(self.last_dir) \
                    else os.path.expanduser("~")
            self.overlay = {"title": "Select hash file", "dir": base,
                            "idx": 0, "scroll": 0, "target": F_FILE}
            self._rebuild_browser()
        elif self.focus == F_VALUE and self.mode == "wordlist":
            items = [("  [ browse filesystem... ]", ("dir", "/usr/share/wordlists"))]
            for p, sz in discover_wordlists():
                items.append((f"{os.path.basename(p):<28} {human_size(sz):>7}  {p}",
                              ("file", p)))
            if len(items) == 1:
                items.append(("  (no wordlists found under /usr/share)", ("noop", None)))
            self.overlay = {"title": "Pick a wordlist", "items": items,
                            "idx": 0, "scroll": 0, "target": F_VALUE, "dir": None}
        elif self.focus == F_RULES:
            items = [("  (none - test words exactly as they are)", ("rule", None))]
            for p, n in discover_rules():
                items.append((f"{os.path.basename(p):<34} {n:>7,} rules", ("rule", p)))
            if len(items) == 1:
                items.append(("  (no hashcat rule files found)", ("noop", None)))
            self.overlay = {"title": "Pick a rule set (word edits)", "items": items,
                            "idx": 0, "scroll": 0, "target": F_RULES, "dir": None}
        else:
            self.add_log("! Ctrl-O works on the Hash file, Wordlist or Rules field.")

    def _rebuild_browser(self):
        d = self.overlay["dir"]
        items = [(".. (up a level)", ("dir", os.path.dirname(d.rstrip("/")) or "/"))]
        try:
            entries = sorted(os.listdir(d), key=str.lower)
        except OSError:
            entries = []
        for e in entries:
            if e.startswith("."):
                continue
            full = os.path.join(d, e)
            if os.path.isdir(full):
                items.append((e + "/", ("dir", full)))
        for e in entries:
            if e.startswith("."):
                continue
            full = os.path.join(d, e)
            if os.path.isfile(full):
                try:
                    sz = human_size(os.path.getsize(full))
                except OSError:
                    sz = "?"
                items.append((f"{e}  ({sz})", ("file", full)))
        self.overlay["items"] = items
        self.overlay["idx"] = 0
        self.overlay["scroll"] = 0
        self.overlay["title"] = f"Browse: {d}"

    def picker_key(self, ch):
        ov = self.overlay
        items = ov["items"]
        if ch in (27, curses.KEY_F8) or ch in (ord("q"),):
            self.overlay = None
            return
        if ch in (curses.KEY_DOWN, ord("\t")):
            ov["idx"] = min(len(items) - 1, ov["idx"] + 1)
        elif ch in (curses.KEY_UP, curses.KEY_BTAB):
            ov["idx"] = max(0, ov["idx"] - 1)
        elif ch == curses.KEY_NPAGE:
            ov["idx"] = min(len(items) - 1, ov["idx"] + 10)
        elif ch == curses.KEY_PPAGE:
            ov["idx"] = max(0, ov["idx"] - 10)
        elif ch in (curses.KEY_ENTER, 10, 13):
            kind, payload = items[ov["idx"]][1]
            if kind == "dir":
                ov["dir"] = payload
                if os.path.isdir(payload):
                    self.last_dir = payload      # remember where we browsed
                self._rebuild_browser()
            elif kind == "file":
                self.fields[ov["target"]].set(payload)
                self.last_dir = os.path.dirname(payload) or self.last_dir
                self.overlay = None
                if ov["target"] == F_FILE:
                    self.refresh_preview()
                else:
                    self.add_log(f"= wordlist: {payload}")
            elif kind == "rule":
                self.rules_path = payload
                self.overlay = None
                if payload:
                    self.add_log(f"= rules: {os.path.basename(payload)}")
                else:
                    self.add_log("= rules: none (exact words)")

    # ---- key handling --------------------------------------------------
    def _editing(self):
        return self.focus in (F_FILE, F_VALUE, F_PROCS)

    def visible_fields(self):
        order = [F_ENGINE, F_FILE, F_MODE, F_VALUE]
        if self.mode == "wordlist" and self.engine == "hashcat":
            order.append(F_RULES)      # rules need hashcat + a wordlist
        if self.engine == "python":
            order.append(F_PROCS)      # worker count is python-only
        order.append(F_START)
        return order

    def handle_key(self, ch):
        if self.overlay is not None:
            self.picker_key(ch)
            return True
        if ch == 17:            # Ctrl-Q
            return False
        if ch == 15:            # Ctrl-O -> picker
            self.open_picker()
            return True
        if ch in (ord("q"), ord("Q")) and not self._editing():
            return False
        if ch in (27, curses.KEY_F8):
            if self.running:
                self.stop()      # Esc while cracking = stop the run
                return True
            return False         # Esc while idle = quit
        if ch in (curses.KEY_DOWN, ord("\t")):
            order = self.visible_fields()
            i = order.index(self.focus) if self.focus in order else -1
            self.focus = order[(i + 1) % len(order)]
            return True
        if ch in (curses.KEY_UP, curses.KEY_BTAB):
            order = self.visible_fields()
            i = order.index(self.focus) if self.focus in order else 0
            self.focus = order[(i - 1) % len(order)]
            return True

        if self.focus == F_ENGINE:
            if ch in (ord(" "), curses.KEY_LEFT, curses.KEY_RIGHT):
                if HASHCAT:
                    self.engine = "hashcat" if self.engine == "python" else "python"
            elif ch in (curses.KEY_ENTER, 10, 13):
                self.start()
            return True

        if self.focus == F_MODE:
            if ch in (ord(" "), curses.KEY_LEFT, curses.KEY_RIGHT):
                self.mode = "mask" if self.mode == "wordlist" else "wordlist"
                if self.focus not in self.visible_fields():
                    self.focus = F_START
            elif ch in (curses.KEY_ENTER, 10, 13):
                self.start()
            return True

        if self.focus == F_RULES:
            if ch in (ord(" "), curses.KEY_ENTER, 10, 13):
                self.open_picker()
            return True

        if self.focus == F_START:
            if ch in (curses.KEY_ENTER, 10, 13, ord(" ")):
                self.start()
            return True

        # text fields
        f = self.fields[self.focus]
        if ch in (curses.KEY_ENTER, 10, 13):
            # Enter on an empty Hash file / Wordlist field opens the browser,
            # so you can find your files without the Ctrl-O chord.
            if self.focus == F_FILE and not f.value.strip():
                self.open_picker()
                return True
            if self.focus == F_VALUE and self.mode == "wordlist" and not f.value.strip():
                self.open_picker()
                return True
            if self.focus == F_FILE:
                self.refresh_preview()
            self.start()
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            f.backspace()
        elif ch == curses.KEY_DC:
            f.delete()
        elif ch == curses.KEY_LEFT:
            f.move(-1)
        elif ch == curses.KEY_RIGHT:
            f.move(1)
        elif ch == curses.KEY_HOME:
            f.cursor = 0
        elif ch == curses.KEY_END:
            f.cursor = len(f.value)
        elif 32 <= ch < 127:
            f.insert(chr(ch))
        return True


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
(C_FRAME, C_ACCENT, C_LABEL, C_INPUT, C_FOCUS, C_OK, C_ERR, C_DIM,
 C_NEON, C_ALERT, C_MAG) = range(1, 12)
NEON = None  # color_pair(C_NEON) | A_BOLD, filled in by init_colors


def init_colors():
    global NEON
    curses.start_color()
    curses.use_default_colors()
    # SCREAM palette: blood red borders, bright-red titles, bone values,
    # grey labels, green for success. 256-colour when available.
    if curses.COLORS >= 256:
        BLOOD, BRIGHT, BONE, GREY, GREEN, BLK, WHT = 124, 196, 253, 242, 40, 16, 15
    else:
        BLOOD = BRIGHT = curses.COLOR_RED
        BONE = WHT = curses.COLOR_WHITE
        GREY = curses.COLOR_WHITE
        GREEN = curses.COLOR_GREEN
        BLK = curses.COLOR_BLACK
    curses.init_pair(C_FRAME, BLOOD, -1)     # blood-red box borders
    curses.init_pair(C_ACCENT, BRIGHT, -1)   # bright-red titles / data
    curses.init_pair(C_LABEL, GREY, -1)      # dim grey field labels
    curses.init_pair(C_INPUT, BONE, -1)      # bone values / log text
    curses.init_pair(C_FOCUS, BLK, BLOOD)    # focused field / selection
    curses.init_pair(C_OK, BLK, GREEN)       # CRACKED highlight (black on green)
    curses.init_pair(C_ERR, WHT, BLOOD)      # errors: bone on blood
    curses.init_pair(C_DIM, GREY, -1)        # muted grey
    curses.init_pair(C_NEON, BRIGHT, -1)     # + A_BOLD = bright red
    curses.init_pair(C_ALERT, BRIGHT, -1)
    curses.init_pair(C_MAG, GREEN, -1)       # green success accent
    NEON = curses.color_pair(C_NEON) | curses.A_BOLD


def safe_addstr(win, y, x, text, attr=0):
    h, w = win.getmaxyx()
    if 0 <= y < h and 0 <= x < w:
        try:
            win.addstr(y, x, text[: max(0, w - x - 1)], attr)
        except curses.error:
            pass


def draw_box(win, y, x, h, w, title="", frame=C_FRAME, tcolor=C_ACCENT):
    cp = curses.color_pair(frame) | curses.A_BOLD
    safe_addstr(win, y, x, "┏" + "━" * (w - 2) + "┓", cp)
    for i in range(1, h - 1):
        safe_addstr(win, y + i, x, "┃", cp)
        safe_addstr(win, y + i, x + w - 1, "┃", cp)
    safe_addstr(win, y + h - 1, x, "┗" + "━" * (w - 2) + "┛", cp)
    if title:
        safe_addstr(win, y, x + 2, f"┫ {title} ┣", curses.color_pair(tcolor) | curses.A_BOLD)


def draw_picker(win, app):
    h, w = win.getmaxyx()
    ov = app.overlay
    bw = min(w - 4, 96)
    bh = min(h - 4, 22)
    x0 = (w - bw) // 2
    y0 = (h - bh) // 2
    for i in range(bh):
        safe_addstr(win, y0 + i, x0, " " * bw, curses.color_pair(C_INPUT))
    draw_box(win, y0, x0, bh, bw, ov["title"][: bw - 6])
    rows = bh - 3
    if ov["idx"] < ov["scroll"]:
        ov["scroll"] = ov["idx"]
    elif ov["idx"] >= ov["scroll"] + rows:
        ov["scroll"] = ov["idx"] - rows + 1
    view = ov["items"][ov["scroll"]:ov["scroll"] + rows]
    for i, (label, _payload) in enumerate(view):
        real = ov["scroll"] + i
        attr = curses.color_pair(C_FOCUS) if real == ov["idx"] else curses.color_pair(C_INPUT)
        safe_addstr(win, y0 + 1 + i, x0 + 2, label.ljust(bw - 4)[: bw - 4], attr)
    hint = "Up/Down move  -  Enter open/select  -  Esc cancel"
    safe_addstr(win, y0 + bh - 1, x0 + 2, f" {hint} ", curses.color_pair(C_DIM))


MSGPAIR = {0: "M1+M2 (challenge)", 1: "M1+M4 (authorized)",
           2: "M2+M3 (authorized)", 3: "M2+M3 (authorized)",
           4: "M3+M4 (authorized)"}


def msgpair_label(mp):
    try:
        return MSGPAIR.get(int(mp, 16) & 0x07, "handshake")
    except (ValueError, TypeError):
        return "handshake"


def draw_target(win, y, x0, box_w, app, box_h=7):
    hs = app.hs or app.hs_preview
    draw_box(win, y, x0, box_h, box_w, "TARGET INTEL", tcolor=C_ALERT)
    ix = x0 + 3
    if not hs:
        safe_addstr(win, y + max(1, box_h // 2), ix,
                    "no target locked  -  drop a .22000 or .pcap here, or press ^O",
                    curses.color_pair(C_DIM) | curses.A_BOLD)
        return

    def row(r, k, v, vattr):
        safe_addstr(win, y + r, ix, k.ljust(9), curses.color_pair(C_LABEL) | curses.A_BOLD)
        safe_addstr(win, y + r, ix + 10, v[:box_w - 15], vattr)

    cyan = curses.color_pair(C_ACCENT) | curses.A_BOLD
    white = curses.color_pair(C_INPUT) | curses.A_BOLD
    apv = f"  <{hs['ap_vendor']}>" if hs.get("ap_vendor") else ""
    dev = f"  {hs['device']}" if hs.get("device") else ""
    stv = f"  <{hs['sta_vendor']}>" if hs.get("sta_vendor") else ""

    # cipher line, enriched from the capture CSV when available
    if hs.get("cipher"):
        cipher = f"{hs['cipher']} / {hs.get('akm', '?')}"
    else:
        cipher = "WPA/TKIP (kd v1)" if hs.get("kd_version") == 1 else "WPA2-CCMP / AES"
    rf = []
    if hs.get("channel"):
        rf.append(f"ch {hs['channel']}")
    if hs.get("rssi"):
        rf.append(f"{hs['rssi']} dBm")
    if hs.get("country"):
        rf.append(hs["country"])
    if rf:
        cipher += "   " + " · ".join(rf)

    # hash line: what kind of crackable material we have
    if hs.get("type") == "PMKID":
        htxt = "PMKID  [+] no client needed"
    else:
        htxt = f"EAPOL {msgpair_label(hs.get('msgpair', ''))}"
        if hs.get("pmkid_available"):
            htxt += "   (+PMKID)"
    if hs.get("networks", 1) > 1:
        htxt += f"   [{hs['networks']} nets, best picked]"

    if box_h >= 7:
        row(1, "SSID", hs["ssid"], NEON)
        row(2, "BSSID", hs["mac_ap"].hex(":") + apv + dev, cyan)
        row(3, "CLIENT", hs["mac_sta"].hex(":") + stv, cyan)
        row(4, "CIPHER", cipher, white)
        row(5, "HASH", htxt, curses.color_pair(C_DIM) | curses.A_BOLD)
    else:  # compact: 2 data rows for short terminals
        row(1, "SSID", f"{hs['ssid']}    {cipher}", NEON)
        row(2, "BSSID", hs["mac_ap"].hex(":") + apv + "    " + htxt, cyan)


def draw(win, app):
    win.erase()
    h, w = win.getmaxyx()
    if h < 20 or w < 58:
        safe_addstr(win, 0, 0, "terminal too small (need >= 58x20)",
                    curses.color_pair(C_ERR))
        win.noutrefresh()
        return

    box_w = min(w - 2, 94)
    x0 = (w - box_w) // 2
    y = 0

    # ---- banner (scales with terminal height) ----
    if h >= 40 and box_w >= 76:
        banner = BANNER_BIG
    elif h >= 30:
        banner = BANNER_SMALL
    else:
        banner = None
    if banner:
        for i, line in enumerate(banner):
            pad = max(0, (box_w - len(line)) // 2)
            attr = NEON if i % 2 == 0 else (curses.color_pair(C_FRAME) | curses.A_BOLD)
            safe_addstr(win, y + i, x0 + pad, line, attr)
        y += len(banner)
        if h >= 28:
            safe_addstr(win, y, x0, TAGLINE[:box_w].center(box_w),
                        curses.color_pair(C_DIM))
            y += 1
    else:
        safe_addstr(win, y, x0, "WPA-VERIFY  //  authorized testing only".center(box_w),
                    NEON)
        y += 1

    # ---- status bar ----
    seg_e = f" ENG:{app.engine.upper()} "
    atk = app.mode.upper()
    if app.mode == "wordlist" and app.engine == "hashcat" and app.rules_path:
        atk += "+" + os.path.basename(app.rules_path).replace(".rule", "")
    seg_m = f" ATK:{atk} "
    if app.running:
        seg_s = " > RUNNING "
        sattr = curses.color_pair(C_ERR) | curses.A_BOLD | curses.A_BLINK
    elif app.result and app.result[0] == "cracked":
        seg_s, sattr = " * CRACKED ", curses.color_pair(C_OK) | curses.A_BOLD
    else:
        seg_s, sattr = " o IDLE ", NEON
    sx = x0
    safe_addstr(win, y, sx, seg_e, curses.color_pair(C_FOCUS) | curses.A_BOLD)
    sx += len(seg_e) + 1
    safe_addstr(win, y, sx, seg_m, curses.color_pair(C_FOCUS) | curses.A_BOLD)
    sx += len(seg_m) + 1
    safe_addstr(win, y, sx, seg_s, sattr)
    clock = time.strftime("%H:%M:%S")
    safe_addstr(win, y, x0 + box_w - len(clock), clock, NEON)
    y += 2 if h >= 30 else 1     # drop the gap on short terminals

    # ---- config box ----
    top = y
    form_h = 9
    draw_box(win, top, x0, form_h, box_w, "CONFIG")
    fx = x0 + 3
    field_w = box_w - 18

    def label(row, text):
        safe_addstr(win, row, fx, text, curses.color_pair(C_LABEL) | curses.A_BOLD)

    def textfield(row, idx):
        focused = app.focus == idx
        f = app.fields[idx]
        bx = fx + 12
        attr = curses.color_pair(C_FOCUS) if focused else curses.color_pair(C_INPUT)
        shown = f.value or " "
        # scroll long paths so the cursor end stays visible
        if len(shown) > field_w:
            shown = "<" + shown[-(field_w - 1):]
        safe_addstr(win, row, bx, shown.ljust(field_w)[:field_w], attr)

    # Engine row
    label(top + 1, "Engine   :")
    eattr = curses.color_pair(C_FOCUS) if app.focus == F_ENGINE else curses.color_pair(C_ACCENT)
    py = "(*) python" if app.engine == "python" else "( ) python"
    hc = "(*) hashcat" if app.engine == "hashcat" else "( ) hashcat"
    safe_addstr(win, top + 1, fx + 12, py, eattr)
    hc_attr = eattr if HASHCAT else curses.color_pair(C_DIM)
    safe_addstr(win, top + 1, fx + 25, hc, hc_attr)
    if not HASHCAT:
        safe_addstr(win, top + 1, fx + 39, "(not installed)", curses.color_pair(C_DIM))

    # Hash file row
    label(top + 2, "Hash file:")
    textfield(top + 2, F_FILE)
    safe_addstr(win, top + 2, fx + 12 + field_w + 1, "^O", curses.color_pair(C_DIM))

    # Attack mode row
    label(top + 3, "Attack   :")
    mattr = curses.color_pair(C_FOCUS) if app.focus == F_MODE else curses.color_pair(C_ACCENT)
    wl = "(*) wordlist" if app.mode == "wordlist" else "( ) wordlist"
    mk = "(*) mask" if app.mode == "mask" else "( ) mask"
    safe_addstr(win, top + 3, fx + 12, wl, mattr)
    safe_addstr(win, top + 3, fx + 27, mk, mattr)

    # Value row
    label(top + 4, "Wordlist :" if app.mode == "wordlist" else "Mask     :")
    textfield(top + 4, F_VALUE)
    if app.mode == "wordlist":
        safe_addstr(win, top + 4, fx + 12 + field_w + 1, "^O", curses.color_pair(C_DIM))

    # Rules row (word edits; hashcat + wordlist only)
    label(top + 5, "Rules    :")
    if app.mode != "wordlist":
        safe_addstr(win, top + 5, fx + 12, "(wordlist mode only)", curses.color_pair(C_DIM))
    elif app.engine != "hashcat":
        safe_addstr(win, top + 5, fx + 12, "(hashcat engine only)", curses.color_pair(C_DIM))
    else:
        rtxt = os.path.basename(app.rules_path) if app.rules_path \
            else "(none - exact words)"
        rattr = curses.color_pair(C_FOCUS) if app.focus == F_RULES \
            else curses.color_pair(C_ACCENT) | curses.A_BOLD
        safe_addstr(win, top + 5, fx + 12, rtxt.ljust(field_w)[:field_w], rattr)
        safe_addstr(win, top + 5, fx + 12 + field_w + 1, "^O", curses.color_pair(C_DIM))

    # Processes row (python only)
    label(top + 6, "Processes:")
    if app.engine == "python":
        textfield(top + 6, F_PROCS)
    else:
        safe_addstr(win, top + 6, fx + 12, "(managed by hashcat)", curses.color_pair(C_DIM))

    # START button
    btn = "  [ START ]  " if not app.running else "  [ RUNNING ]  "
    battr = curses.color_pair(C_OK) | curses.A_BOLD
    if app.focus == F_START and not app.running:
        battr |= curses.A_REVERSE
    safe_addstr(win, top + 7, fx, btn, battr)
    if app.running:
        safe_addstr(win, top + 7, fx + len(btn) + 2, "(Esc/F8 to stop)", curses.color_pair(C_DIM))

    # ---- target intel box ----
    y = top + form_h + 1
    avail = h - 1 - y            # rows left above the footer
    if avail >= 7 + 1 + 5:       # full target + progress
        tgt_h = 7
    elif avail >= 4 + 1 + 5:     # compact target + progress
        tgt_h = 4
    else:                        # no room for target; keep progress visible
        tgt_h = 0
    if tgt_h:
        draw_target(win, y, x0, box_w, app, tgt_h)
        y += tgt_h + 1
    stat_top = y

    # ---- progress box ----
    draw_box(win, stat_top, x0, 5, box_w, "PROGRESS")
    bar_w = box_w - 8
    p = app.progress
    done = (not app.running) and app.result is not None
    if done:
        kind, data = app.result
        cnt = el = None
        if kind == "cracked":
            key, cnt, el = data
            green = curses.color_pair(C_MAG) | curses.A_BOLD
            safe_addstr(win, stat_top + 1, x0 + 3, "█" * bar_w, green)
            safe_addstr(win, stat_top + 2, x0 + 3,
                        f"[+] FOUND     key: {key}"[:bar_w], green)
        elif kind == "exhausted":
            cnt, el = data
            red = curses.color_pair(C_ALERT) | curses.A_BOLD
            safe_addstr(win, stat_top + 1, x0 + 3, "█" * bar_w, red)
            safe_addstr(win, stat_top + 2, x0 + 3,
                        "[-] NOT FOUND     keyspace exhausted, no match", red)
        elif kind == "stopped":
            cnt, el = data
            dim = curses.color_pair(C_DIM) | curses.A_BOLD
            safe_addstr(win, stat_top + 1, x0 + 3, "▓" * bar_w, dim)
            safe_addstr(win, stat_top + 2, x0 + 3, "[!] STOPPED by operator", dim)
        else:  # error
            safe_addstr(win, stat_top + 2, x0 + 3,
                        f"[x] ERROR: {data}"[:bar_w],
                        curses.color_pair(C_ALERT) | curses.A_BOLD)
        if cnt is not None:
            safe_addstr(win, stat_top + 3, x0 + 3,
                        f"{cnt:,} candidates in {el:.1f}s",
                        curses.color_pair(C_DIM) | curses.A_BOLD)
    elif p and p.get("total"):
        pct = min(1.0, p["count"] / p["total"]) if p["total"] else 0
        filled = int(pct * bar_w)
        if p["count"] and filled == 0:      # show a sliver for tiny-but-nonzero progress
            filled = 1
        bar = "█" * filled + "░" * (bar_w - filled)
        safe_addstr(win, stat_top + 1, x0 + 3, bar, NEON)
        safe_addstr(win, stat_top + 2, x0 + 3,
                    f"{pct * 100:5.1f}%    ETA {fmt_eta(p.get('eta'))}", NEON)
        line = (f"{p['count']:,} / {p['total']:,}    "
                f"{p['rate']:,.0f} h/s    elapsed {p['elapsed']:.1f}s")
        safe_addstr(win, stat_top + 3, x0 + 3, line, curses.color_pair(C_DIM) | curses.A_BOLD)
    elif p:  # running but total unknown
        el = p.get("elapsed", 0)
        pos = int((el * 10) % bar_w)
        bar = list("░" * bar_w)
        for k in range(8):
            bar[(pos + k) % bar_w] = "█"
        safe_addstr(win, stat_top + 1, x0 + 3, "".join(bar), NEON)
        safe_addstr(win, stat_top + 2, x0 + 3,
                    f"{p['count']:,} tried    {p['rate']:,.0f} h/s    elapsed {el:.1f}s", NEON)
    elif app.running:
        # running but no numeric status yet (hashcat kernel init / dict cache)
        pos = int((time.time() * 12) % bar_w)
        bar = list("░" * bar_w)
        for k in range(8):
            bar[(pos + k) % bar_w] = "█"
        safe_addstr(win, stat_top + 1, x0 + 3, "".join(bar), NEON)
        safe_addstr(win, stat_top + 2, x0 + 3,
                    (app.status_msg or "initializing...")[:bar_w],
                    curses.color_pair(C_DIM) | curses.A_BOLD)
    else:
        safe_addstr(win, stat_top + 2, x0 + 3,
                    "standby - configure above, then hit START",
                    curses.color_pair(C_DIM) | curses.A_BOLD)
    if app.status_msg and p:
        safe_addstr(win, stat_top + 3, x0 + box_w - len(app.status_msg) - 4,
                    app.status_msg, curses.color_pair(C_DIM))

    # ---- result banner ----
    res_top = stat_top + 6
    log_top = res_top
    if app.result:
        kind, data = app.result
        if kind == "cracked":
            found, count, el = data
            hs = app.hs or app.hs_preview or {}
            green = curses.color_pair(C_MAG) | curses.A_BOLD
            bone = curses.color_pair(C_INPUT) | curses.A_BOLD
            dim = curses.color_pair(C_DIM) | curses.A_BOLD
            # build a full intel dump - only rows the file actually provides
            rows = [("KEY", found, curses.color_pair(C_OK) | curses.A_BOLD)]
            if hs.get("ssid"):
                rows.append(("SSID", hs["ssid"], bone))
            if hs.get("mac_ap"):
                v = f"  <{hs['ap_vendor']}>" if hs.get("ap_vendor") else ""
                d = f"  {hs['device']}" if hs.get("device") else ""
                rows.append(("BSSID", hs["mac_ap"].hex(":") + v + d, bone))
            if hs.get("mac_sta"):
                v = f"  <{hs['sta_vendor']}>" if hs.get("sta_vendor") else ""
                rows.append(("CLIENT", hs["mac_sta"].hex(":") + v, bone))
            if hs.get("cipher") or hs.get("kd_version"):
                cip = (f"{hs['cipher']} / {hs.get('akm', '?')}" if hs.get("cipher")
                       else ("WPA/TKIP" if hs.get("kd_version") == 1 else "WPA2-CCMP/AES"))
                rf = []
                if hs.get("channel"):
                    rf.append(f"ch {hs['channel']}")
                if hs.get("rssi"):
                    rf.append(f"{hs['rssi']} dBm")
                if hs.get("country"):
                    rf.append(hs["country"])
                if rf:
                    cip += "   " + " · ".join(rf)
                rows.append(("CIPHER", cip, bone))
            if hs.get("type"):
                htxt = ("PMKID" if hs["type"] == "PMKID"
                        else f"EAPOL {msgpair_label(hs.get('msgpair', ''))}")
                rows.append(("HASH", htxt, dim))
            if hs.get("ip"):
                rows.append(("IP", hs["ip"], bone))
            rows.append(("STATS", f"{count:,} candidates in {el:.1f}s", dim))

            avail = h - 1 - res_top
            box_h = min(len(rows) + 2, max(3, avail))
            draw_box(win, res_top, x0, box_h, box_w, "CRACKED", frame=C_MAG, tcolor=C_OK)
            for i, (k, v, attr) in enumerate(rows):
                if i + 1 >= box_h - 1:
                    break
                safe_addstr(win, res_top + 1 + i, x0 + 3,
                            k.ljust(8), curses.color_pair(C_LABEL) | curses.A_BOLD)
                safe_addstr(win, res_top + 1 + i, x0 + 12, str(v)[:box_w - 16], attr)
            log_top = res_top + box_h + 1
        elif kind == "error":
            draw_box(win, res_top, x0, 3, box_w, "ERROR", frame=C_ERR, tcolor=C_ERR)
            safe_addstr(win, res_top + 1, x0 + 3, str(data)[:box_w - 6],
                        curses.color_pair(C_ALERT) | curses.A_BOLD)
            log_top = res_top + 4
        else:
            txt = ("keyspace exhausted - no match" if kind == "exhausted"
                   else "stopped by operator")
            draw_box(win, res_top, x0, 3, box_w, "DONE")
            safe_addstr(win, res_top + 1, x0 + 3, txt, curses.color_pair(C_DIM) | curses.A_BOLD)
            log_top = res_top + 4

    # ---- log box ----
    log_h = h - log_top - 2
    if log_h >= 3:
        draw_box(win, log_top, x0, log_h, box_w, "LOG")
        for i, ln in enumerate(app.log[-(log_h - 2):]):
            color, bold = C_INPUT, 0
            if ln.startswith("+"):
                color, bold = C_MAG, curses.A_BOLD
            elif ln.startswith("!"):
                color, bold = C_ALERT, curses.A_BOLD
            elif ln.startswith(("-", "=")):
                color = C_DIM
            safe_addstr(win, log_top + 1 + i, x0 + 2, ln[:box_w - 4],
                        curses.color_pair(color) | bold)

    footer = ("[Tab] move  [Space] toggle  [^O] browse  [Enter] run  "
              "[Esc] stop/QUIT  [^Q] quit")
    safe_addstr(win, h - 1, x0, footer[:box_w].center(box_w),
                curses.color_pair(C_FRAME) | curses.A_BOLD)

    if app.overlay is not None:
        draw_picker(win, app)

    win.noutrefresh()


RAIN_CHARS = ("ｦｧｨｩｪｫｬｭｮｯｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓ"
              "0123456789#%&*<>|/=+$@")

SCREAM_TAG = "what's on your network?"


def _hbox(stdscr, y, x, h, w, title="", color=C_FRAME, tcolor=C_ACCENT):
    """Heavy-line box (SCREAM box.HEAVY vibe)."""
    cp = curses.color_pair(color) | curses.A_BOLD
    def put(yy, xx, ch):
        try:
            stdscr.addstr(yy, xx, ch, cp)
        except curses.error:
            pass
    put(y, x, "┏" + "━" * (w - 2) + "┓")
    for i in range(1, h - 1):
        put(y + i, x, "┃"); put(y + i, x + w - 1, "┃")
    put(y + h - 1, x, "┗" + "━" * (w - 2) + "┛")
    if title:
        try:
            stdscr.addstr(y, x + 3, f" {title} ", curses.color_pair(tcolor) | curses.A_BOLD)
        except curses.error:
            pass


def matrix_skull(stdscr):
    """Clean SCREAM-style splash: WPA-VERIFY wordmark + tagline. Any key skips."""
    try:
        h, w = stdscr.getmaxyx()
        if h < 12 or w < 44:
            return
        stdscr.erase()
        blood = curses.color_pair(C_FRAME) | curses.A_BOLD
        bright = curses.color_pair(C_ACCENT) | curses.A_BOLD
        dim = curses.color_pair(C_DIM)

        banner = BANNER_BIG if (w >= 76 and h >= 22) else BANNER_SMALL
        bw = max(len(r) for r in banner)
        box_w = min(w - 4, bw + 10)
        bx = max(0, (w - box_w) // 2)
        box_h = len(banner) + 4
        y = max(0, (h - box_h) // 2)

        # framed wordmark panel (blood heavy box, bright-red wordmark)
        _hbox(stdscr, y, bx, box_h, box_w, "WPA-VERIFY", C_FRAME, C_ACCENT)
        for i, line in enumerate(banner):
            xx = bx + max(1, (box_w - len(line)) // 2)
            try:
                stdscr.addstr(y + 2 + i, xx, line, bright if i % 2 == 0 else blood)
            except curses.error:
                pass
        yy = y + box_h
        for txt, attr in ((SCREAM_TAG, dim | curses.A_ITALIC),
                          ("press any key", dim)):
            xx = max(0, (w - len(txt)) // 2)
            if yy < h:
                try:
                    stdscr.addstr(yy, xx, txt, attr)
                except curses.error:
                    pass
            yy += 1

        stdscr.refresh()
        stdscr.nodelay(False)
        stdscr.timeout(15000)
        stdscr.getch()
        stdscr.nodelay(True)
        stdscr.erase()
    except curses.error:
        pass


def matrix_rain(stdscr, seconds=2.4):
    """Red digital-rain splash - actual animated characters. Any key skips."""
    try:
        h, w = stdscr.getmaxyx()
        if h < 8 or w < 24:
            return
        stdscr.nodelay(True)
        cols = list(range(0, w - 1))
        drops = [random.randint(-h * 2, 0) for _ in cols]
        speed = [random.choice((1, 1, 1, 2)) for _ in cols]
        deep = curses.color_pair(C_FRAME)
        red = curses.color_pair(C_ACCENT)
        bright = curses.color_pair(C_ACCENT) | curses.A_BOLD
        head = curses.color_pair(C_INPUT) | curses.A_BOLD    # white tip
        title = "W P A - V E R I F Y"
        t0 = time.time()
        while time.time() - t0 < seconds:
            for i, x in enumerate(cols):
                y = drops[i]
                for k in range(0, 12):
                    yy = y - k
                    if 0 <= yy < h:
                        ch = random.choice(RAIN_CHARS)
                        attr = head if k == 0 else (bright if k <= 2 else
                               (red if k <= 6 else deep))
                        try:
                            stdscr.addstr(yy, x, ch, attr)
                        except curses.error:
                            pass
                clr = y - 12
                if 0 <= clr < h:
                    try:
                        stdscr.addstr(clr, x, " ")
                    except curses.error:
                        pass
                drops[i] += speed[i]
                if drops[i] - 12 > h and random.random() > 0.90:
                    drops[i] = random.randint(-6, 0)
            tx = max(0, (w - len(title)) // 2)
            try:
                stdscr.addstr(h // 2, tx, title, curses.color_pair(C_INPUT) | curses.A_BOLD)
                sub = "// authorized testing only //"
                stdscr.addstr(h // 2 + 1, max(0, (w - len(sub)) // 2), sub,
                              curses.color_pair(C_ACCENT) | curses.A_BOLD)
            except curses.error:
                pass
            stdscr.refresh()
            if stdscr.getch() != -1:
                break
            time.sleep(0.045)
        stdscr.erase()
    except curses.error:
        pass


_SKIP_RAIN = False


def run(stdscr, prefill_file):
    curses.curs_set(0)
    init_colors()
    if not _SKIP_RAIN:
        matrix_skull(stdscr)
    try:
        curses.set_escdelay(25)   # make the Esc key respond quickly
    except Exception:  # noqa: BLE001 - not on every curses build
        pass
    try:
        # Disable XON/XOFF flow control so Ctrl-Q / Ctrl-S reach the app
        # instead of being swallowed by the terminal driver.
        attrs = termios.tcgetattr(0)
        attrs[0] &= ~(termios.IXON | termios.IXOFF | termios.IXANY)
        termios.tcsetattr(0, termios.TCSANOW, attrs)
    except Exception:  # noqa: BLE001 - no tty (e.g. piped)
        pass
    stdscr.nodelay(True)
    stdscr.keypad(True)
    app = App(prefill_file)
    app.refresh_preview()

    while True:
        try:
            app.drain_events()
            draw(stdscr, app)
            curses.doupdate()
            ch = stdscr.getch()
            if ch == -1:
                time.sleep(0.03)
                continue
            if ch == curses.KEY_RESIZE:
                continue
            if not app.handle_key(ch):
                break
        except KeyboardInterrupt:
            break

    # Tear down instantly: hard-kill any hashcat process group right away so
    # quitting never hangs or leaves hashcat pegging the CPU.
    if app.stop_event:
        app.stop_event.set()
    if app.hc_pid:
        try:
            os.killpg(os.getpgid(app.hc_pid), signal.SIGKILL)
        except OSError:
            pass
    if app.thread and app.thread.is_alive():
        app.thread.join(timeout=1.0)


def main():
    import argparse
    import locale
    locale.setlocale(locale.LC_ALL, "")   # enable UTF-8 glyphs (rain, box drawing)
    ap = argparse.ArgumentParser(description="Terminal UI for WPA/WPA2 cracking")
    ap.add_argument("file", nargs="?", default="", help="optional .22000 file to pre-fill")
    ap.add_argument("--no-rain", action="store_true", help="skip the intro splash")
    args = ap.parse_args()
    global _SKIP_RAIN
    _SKIP_RAIN = args.no_rain
    try:
        curses.wrapper(run, clean_path(args.file) if args.file else "")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
