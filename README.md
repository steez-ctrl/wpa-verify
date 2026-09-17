# wpa-verify

A pure-Python, CPU-only WPA/WPA2 passphrase verifier and cracker for hashcat
**22000** (`WPA*02` EAPOL) files. No GPU, no hashcat, no Kali required — runs
anywhere Python 3 runs. Built for a pentesting course, for use **only against
networks you own or are explicitly authorized to test**.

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

## Usage

```bash
# Dictionary attack (uses all CPU cores):
python3 wpa_crack.py capture.22000 --wordlist rockyou.txt

# Brute-force mask (?d = digit, ?l = lower, ?u = upper, ?s = symbol, ?a = all):
python3 wpa_crack.py capture.22000 --mask "?d?d?d?d?d?d?d?d"

# Word + digits:
python3 wpa_crack.py capture.22000 --mask "Summer?d?d?d?d"

# Limit worker processes:
python3 wpa_crack.py capture.22000 --wordlist rockyou.txt --processes 8
```

On Parrot/Kali, rockyou is built in:

```bash
sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz
python3 wpa_crack.py capture.22000 --wordlist /usr/share/wordlists/rockyou.txt
```

## Getting a .22000 file

Capture a handshake and convert it with `hcxdumptool` + `hcxpcapngtool`
(from the hcxtools project) against a network you control.

## Legal

For authorized security testing and education only. Cracking WPA handshakes
from networks you do not own or have written permission to test is illegal in
most jurisdictions. You are responsible for how you use this.
