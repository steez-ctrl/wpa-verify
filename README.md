# wpa-verify

A CPU-friendly WPA/WPA2 passphrase verifier and cracker for hashcat **22000**
(`WPA*02` EAPOL) files, wrapped in a zero-dependency terminal UI. It ships a
built-in pure-Python engine (runs anywhere Python 3 does — no GPU, no Kali) and
will also drive a local `hashcat` if one is installed. Built for a pentesting
course, for use **only against networks you own or are explicitly authorized
to test**.

## What it does

It reproduces the WPA2 key-derivation and checks candidate passphrases against
a captured handshake:

```
PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)
PTK = PRF-512(PMK, "Pairwise key expansion", macs || nonces)
KCK = PTK[0:16]
MIC = HMAC-SHA1(KCK, eapol)[0:16]   # key descriptor version 2 (WPA2)
```

If the computed MIC matches the handshake's MIC, the passphrase is correct.
The password is **not** stored in the handshake — the only way to recover an
unknown one is to test candidates (dictionary or mask).

## Terminal UI

An interactive front-end (pure standard-library `curses`, no extra deps) with
a **blood-red / bone** theme, heavy-bordered panels and a **Ghostface** mask
intro splash:

```bash
python3 wpa_tui.py                 # empty form (with intro splash)
python3 wpa_tui.py capture.22000   # pre-fill the hash file
python3 wpa_tui.py --no-rain       # skip the intro splash
```

Press any key at the splash to continue. On the **Hash file** or **Wordlist**
field, just press **Enter** (when empty) to open a file browser — it starts in
your home folder and remembers the last folder you used, so no `Ctrl-O` chord
is needed.

### Launch by clicking an icon

Double-click **wpa-verify** on the desktop (or find it in the application
menu — search "wpa-verify") and it opens the UI in a terminal window. The
first time, KDE may ask to confirm running an executable — choose *Continue*.

The icon just runs `launch-wpa-verify.sh`, which opens the tool in whatever
terminal you have (Konsole, GNOME Terminal, xterm, …). To (re)install it:

```bash
chmod +x launch-wpa-verify.sh
cp wpa-verify.desktop ~/.local/share/applications/   # menu entry
cp wpa-verify.desktop ~/Desktop/                     # desktop icon
chmod +x ~/Desktop/wpa-verify.desktop
```

Edit the `Exec=` / `Path=` lines in `wpa-verify.desktop` if you move the
project folder.

What it gives you:

- **Two engines** — `python` (the built-in CPU engine) or `hashcat`
  (auto-detected; used by default when installed). Toggle with **Space** on
  the Engine row. On a GPU-less box hashcat runs its CPU kernel — still
  faster than pure Python for WPA2's PBKDF2.
- **Drop a hash *or a raw capture*** — drag a `.22000`, **or a `.pcap` /
  `.pcapng`** straight off `hcxdumptool`, onto the terminal. Captures are
  converted with `hcxpcapngtool` automatically; if the capture holds several
  networks, the **strongest handshake is auto-picked**. Type a path or press
  **Ctrl-O** to browse instead.
- **Target intel panel** — shows exactly what you're cracking: SSID, BSSID
  and client MAC (with hardware **vendor** from the local IEEE/nmap OUI DB),
  **cipher / AKM, channel, RSSI, country** (from the capture), and the
  handshake type — EAPOL message-pair (e.g. *M2+M3 authorized*) or **PMKID**.
- **Pick a wordlist** — **Ctrl-O** on the Wordlist field lists the wordlists
  installed on the machine (rockyou, seclists, …) with sizes, or lets you
  browse the filesystem. Gzipped lists like `rockyou.txt.gz` are
  auto-extracted once to `~/.cache/wpa-verify/`.
- **Rules (word edits)** — with the **hashcat** engine + a wordlist, the
  **Rules** field (Space or Ctrl-O) lets you pick a hashcat rule set
  (`best64`, `rockyou-30000`, `dive`, …). Rules mutate each word — append
  digits, capitalise, leetspeak — so `password` also tries `Password1`,
  `p@ssw0rd`, etc. Huge coverage boost for human-chosen passwords. (Rules are
  a hashcat feature; the pure-Python engine tests words as-is.)
- **Real progress** — a live percentage bar and ETA for both engines
  (wordlists are line-counted; masks use their keyspace). On completion the
  progress panel says **`[+] FOUND` + the key**, or **`[-] NOT FOUND`**, with
  the candidate count and elapsed time.
- **Full CRACKED panel** — when a key is found, the result panel lists
  everything the file provides: the **key**, SSID, **BSSID** and **client MAC**
  (with vendor/device), cipher/AKM, channel, RSSI, country, handshake type, and
  the run stats. (A WPA handshake is layer-2, so true **IP** addresses aren't in
  it — those only appear if a `.pcap` is decrypted with the recovered key.)

Keys: **Up/Down** / **Tab** move · **Space** toggle · **Ctrl-O** browse ·
**Enter** start · **Esc** stops a run, or **quits when idle** · **Ctrl-Q**
quits from anywhere (even mid-typing) · **q** quits when not in a text field.

Mask placeholders (same as hashcat): `?d` digit · `?l` lower · `?u` upper ·
`?s` symbol · `?a` all printable. Literal characters are used as-is, e.g.
`Summer?d?d?d?d`. WPA passphrases are 8–63 characters.

### Parrot OS notes

Everything above is preinstalled on Parrot. `hashcat` and `hcxpcapngtool`
are on `PATH`, and rockyou lives at `/usr/share/wordlists/rockyou.txt.gz`
(the UI extracts it for you the first time you pick it). No GPU is needed —
the CPU kernel is used automatically.

## Getting a capture

Capture a handshake with `hcxdumptool` against a network you control, then
just **drop the resulting `.pcap`/`.pcapng` into the UI** — it converts to
`.22000` for you (no manual `hcxpcapngtool` step needed). If you already have
a `.22000`, drop that.

> **PMKID note:** captures may yield a PMKID (`WPA*01`) instead of a 4-way
> EAPOL handshake. hashcat cracks both; the pure-Python engine only does
> EAPOL, so for a PMKID-only target switch **Engine** to `hashcat` (Space).

## Legal

For authorized security testing and education only. Cracking WPA handshakes
from networks you do not own or have written permission to test is illegal in
most jurisdictions. You are responsible for how you use this.
