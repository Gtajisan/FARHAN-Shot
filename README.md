<div align="center">

# FARHAN-Shot

### Advanced WPS Penetration Testing Tool

[![Python 3.6+](https://img.shields.io/badge/Python-3.6+-yellow.svg)](http://www.python.org/download/)
[![OS](https://img.shields.io/badge/Tested%20On-Linux%20%7C%20Android-yellowgreen.svg)](https://termux.com/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Termux%20%7C%20Kali%20%7C%20Linux-orange.svg)]()

<p align="center">
  <img src="https://user-images.githubusercontent.com/75953873/115979290-66309900-a55b-11eb-8259-4b125efc42bb.png" width="500"/>
</p>

> **Educational and Authorized Penetration Testing Only.**  
> Do NOT use on networks you do not own or have explicit permission to test.  
> The author is not responsible for any misuse.

---

### Follow & Support

<a href="https://youtu.be/5janYQg1-Yw?si=jua2TI2c_k9slAkC" target="_blank">
  <img align="center" src="https://raw.githubusercontent.com/rahuldkjain/github-profile-readme-generator/master/src/images/icons/Social/youtube.svg" alt="YouTube" height="30" width="40"/>
</a>
<a href="https://m.facebook.com/story.php?story_fbid=pfbid0EHHt7trGAv99XWDk1onVJ8XPTRZzv7KNfschNu7K9yjvo3Vh3jTLcxMPDkGm9D15l&id=100094924471568&mibextid=ZbWKwL" target="_blank">
  <img align="center" src="https://raw.githubusercontent.com/rahuldkjain/github-profile-readme-generator/master/src/images/icons/Social/facebook.svg" alt="Facebook" height="30" width="40"/>
</a>
<a href="https://www.mediafire.com/file/ol1bgomiymum5yu/Termux_0.118.0%252Bbe66cff.apk/file" target="_blank">
  <img align="center" src="https://i.postimg.cc/2jHrxZfH/images.png" alt="Termux APK" height="30" width="40"/>
</a>

</div>

---

## Overview

**FARHAN-Shot** is a powerful WPS (Wi-Fi Protected Setup) penetration testing tool based on **OneShot 0.0.2** by rofl0r, heavily modified and extended by **FARHAN**. It performs WPS attacks **without switching to monitor mode**, making it practical for both rooted Android (Termux) and standard Linux systems.

The tool integrates multiple attack strategies, intelligent PIN generation from a large vendor database, and detailed WPS vulnerability analysis so you always know exactly what the target AP is doing and why.

---


## Requirements

| Requirement | Notes |
|---|---|
| **Python 3.6+** | Core runtime |
| **wpa_supplicant** | Must be compiled with WPS support (`CONFIG_WPS=y`) |
| **pixiewps** | Required for Pixie Dust attacks |
| **iw** | Required for Wi-Fi scanning |
| **Root access** | Required on both Linux and Android |

---

## Screenshots (Termux)

<p align="center">
  <img width="47%" src="https://i.postimg.cc/fbzJnQL6/Screenshot-20231026-084714-Termux.png"/>
  <img width="47%" src="https://i.postimg.cc/MKhWpDTR/Screenshot-20231029-202035-Termux.png"/>
</p>

---

## Installation

### One-Line Installer (Termux — Recommended)

```bash
curl -sSf https://raw.githubusercontent.com/Gtajisan/FARHAN-Shot_Termux_installer/master/installer.sh | bash && \
curl -sL https://raw.githubusercontent.com/Gtajisan/Termux-fix/main/fix_sudo.sh | bash && \
sudo rm -rf FARHAN-Shot && \
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git && \
chmod +x FARHAN-Shot/main.py
```

> Can't follow the steps? Click here for the [full installer guide](https://github.com/Gtajisan/FARHAN-Shot_Termux_installer).

---

### Manual Installation (Termux)

**Step 1 — Install dependencies:**

```bash
pkg update && pkg upgrade -y
pkg install root-repo -y
pkg install git tsu python wpa-supplicant pixiewps iw openssl -y
termux-setup-storage
```

**Step 2 — Clone the repo:**

```bash
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git
chmod +x FARHAN-Shot/main.py
```

---

### Manual Installation (Kali Linux / Debian)

```bash
sudo apt update
sudo apt install -y git python3 wpasupplicant pixiewps iw
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git
chmod +x FARHAN-Shot/main.py
```

---

## Before You Start

> **Important — Do this before running the tool:**

1. Turn **OFF** your system Wi-Fi
2. Turn **ON** a mobile hotspot (if on Android)
3. Turn **ON** Location services (required for Wi-Fi scanning on Android)
4. Make sure you are running as **root** (`sudo` or `tsu`)

---

## Usage

### Quick Start

```bash
# Scan for WPS networks and auto-attack (most common)
sudo python3 FARHAN-Shot/main.py -i wlan0 -K

# Or from inside the folder
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -K

# Using the bash launcher
bash FARHAN-Shot.sh
```

---

### Full Command Reference

```
Required:
  -i, --interface <wlan0>     Network interface to use

Attack modes:
  -K, --pixie-dust            Run Pixie Dust attack (recommended first)
  -B, --bruteforce            Run online WPS bruteforce
  --pbc                       Push Button Connect mode

Target selection:
  -b, --bssid <MAC>           Target a specific AP by BSSID
  -p, --pin <pin>             Use a specific WPS PIN (4 or 8 digits)

Options:
  -d, --delay <seconds>       Delay between PIN attempts (default: 0)
  -w, --write                 Save cracked credentials to file
  -F, --pixie-force           Run pixiewps with --force (wider seed range)
  -X, --show-pixie-cmd        Always print the pixiewps command used
  --vuln-list <file>          Custom vulnerable devices list (default: vulnwsc.txt)
  --iface-down                Bring interface down after tool exits
  -l, --loop                  Keep scanning and attacking in a loop
  -r, --reverse-scan          Reverse network list order (useful on small screens)
  --mtk-wifi                  Enable MediaTek Wi-Fi driver on startup/exit
  -v, --verbose               Verbose output (shows raw wpa_supplicant log)
  --help                      Show help
```

---

### Common Usage Examples

| Command | Description |
|---|---|
| `sudo python3 main.py -i wlan0 -K` | Scan networks, auto-select and Pixie Dust attack |
| `sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K` | Pixie Dust on a specific target |
| `sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B` | Online bruteforce on a specific target |
| `sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B -p 1234` | Bruteforce starting from PIN prefix 1234 |
| `sudo python3 main.py -i wlan0 -K -w` | Pixie Dust + save results to file |
| `sudo python3 main.py -i wlan0 -K -F` | Pixie Dust with extended --force seed range |
| `sudo python3 main.py -i wlan0 -K -l` | Loop mode — keep scanning after each attack |
| `sudo python3 main.py --help` | Show full help |

---

## WPS Status Indicators (Scanner)

The scanner color-codes every AP so you know what you're looking at at a glance:

| Color | Meaning |
|---|---|
| 🟢 Green | Possibly vulnerable — matches known weak device list |
| 🔴 Red | WPS locked — AP has locked WPS after failed attempts |
| 🟡 Yellow | Already stored — credentials cracked and saved previously |
| White | WPS enabled but not classified |

---

## How the Pixie Dust Attack Works

1. The tool connects to the AP and starts a WPS handshake
2. During the M1–M7 exchange, the AP reveals cryptographic nonces (`E-Hash1`, `E-Hash2`, `PKE`, `E-Nonce`, `AuthKey`)
3. These values are fed to `pixiewps`, which tries to crack the WPS PIN **offline**
4. If the AP's random number generator (RNG) is weak or predictable, `pixiewps` recovers the PIN
5. If the AP "might be vulnerable" (green hint), the tool automatically retries with `--force` for a wider seed range
6. On success, the tool reconnects with the real PIN to retrieve the full WPA2 passphrase

> **PIN not found / data incomplete?**  
> This means the AP progressed the handshake but did not reveal all required fields, OR the RNG is strong. The tool will tell you exactly which fields are missing and at which M-message the handshake stopped.

---

## Troubleshooting

### `RTNETLINK answers: Operation not possible due to RF-kill`
Your wireless interface is blocked. Run:
```bash
sudo rfkill unblock wifi
```

### `Device or resource busy (-16)`
Another process is using the interface (NetworkManager, system wpa_supplicant). Try:
```bash
sudo systemctl stop NetworkManager
sudo pkill wpa_supplicant
# Then retry with:
sudo python3 main.py -i wlan0 -K --iface-down
```

### `wpa_supplicant returned an error`
Your wpa_supplicant may not be compiled with WPS support. Check:
```bash
wpa_supplicant -v | grep WPS
# If blank, reinstall: pkg install wpa-supplicant (Termux) or apt install wpasupplicant (Kali)
```

### `wlan0 interface disappears when Wi-Fi is disabled (MediaTek SoC)`
Use the MediaTek Wi-Fi driver flag:
```bash
sudo python3 main.py -i wlan0 -K --mtk-wifi
```

### `Pixie Dust failed — PIN not found`
- Move closer to the AP for a stronger signal
- Re-run with `-K` to collect **fresh** nonce data (nonces expire each session)
- Try adding `-F` to force a wider seed range:
  ```bash
  sudo python3 main.py -i wlan0 -b <BSSID> -K -F
  ```
- Run with `-v` to see the full wpa_supplicant output and diagnose missing fields

### `No WPS networks found`
- Make sure system Wi-Fi is **off** before running
- Make sure your interface is up: `sudo ip link set wlan0 up`
- Try refreshing the scan (press Enter in the network list)

---

## Updating

### Update via Git
```bash
cd FARHAN-Shot && git pull
```

### Update via built-in updater
```bash
python3 update.py
```

---

## Uninstall

```bash
sudo rm -rf FARHAN-Shot
```

---

## File Structure

```
FARHAN-Shot/
├── main.py            # Core tool — all WPS logic, scanner, and attack engine
├── setup.py           # Termux installer/uninstaller
├── update.py          # Auto-updater
├── installer.sh       # One-line installer entry point
├── FARHAN-Shot.sh     # Bash launcher shortcut
├── vulnwsc.txt        # Vulnerable device WSC model list (used for green highlighting)
├── vulnwsc_original.txt  # Original unmodified vulnerable device list
├── pins.csv           # 3,336-entry static PIN database (OUI prefix → default PIN)
├── changes.txt        # Full changelog and commit history
└── reports/           # Auto-created — stores cracked credentials (.txt and .csv)
```
---
## Features

| Feature | Description |
|---|---|
| **Pixie Dust Attack** | Offline WPS cracking using AP nonce/hash weaknesses (v1.5 extended logic) |
| **Online WPS Bruteforce** | Smart sequential half-PIN bruteforce with rate-limit handling |
| **WPS PIN Generation** | 3WiFi offline algorithms + 50+ vendor-specific static/MAC-based PINs |
| **CSV PIN Database** | 3,336 known default PINs from `pins.csv` matched by MAC OUI prefix |
| **WPS State Classifier** | Detects enabled/disabled/locked/rate-limited/PBC-mode WPS per AP |
| **Router Behavior Analysis** | Classifies AP as safe / weak / patched based on WPS handshake behavior |
| **Pixie Dust Susceptibility** | Detects modern RNG weakness and nonce weaknesses per AP |
| **Wi-Fi Scanner** | Color-coded iw scanner highlighting vulnerable, locked, and stored APs |
| **No Brute-force by Default** | Targeted attacks first — brute-force only when explicitly enabled |
| **Structured Log System** | Detailed error/debug logs for diagnosing any handshake failure |
| **Android/Termux Support** | Native Termux integration with MediaTek Wi-Fi driver support |
| **Result Saving** | Saves cracked credentials to `.txt` and `.csv` report files |


---

## Credits & Acknowledgements

| Person | Contribution |
|---|---|
| **FARHAN-MUH-TASIM** | Created and modified FARHAN-Shot — extended Pixie Dust logic, PIN engine, WPS analysis, log system |
| **DRYGDRYG** | Original OneShot Python author and real developer |
| **rofl0r** | Initial OneShot 0.0.2 C implementation |
| **Monohrom** | Testing, bug catching, and ideas |
| **Wiire** | Developed pixiewps |
| **Mohammad Al Amin** | Source and tool development |

---

<div align="center">

**FARHAN-Shot** — Built for learning and authorized security research.  
Always get permission before testing. Test responsibly.

</div>
