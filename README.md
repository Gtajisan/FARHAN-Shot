<div align="center">

<img src="https://user-images.githubusercontent.com/75953873/115979290-66309900-a55b-11eb-8259-4b125efc42bb.png" width="500"/>

<h1>FARHAN-Shot</h1>

<p><em>Advanced WPS Penetration Testing Framework</em></p>

[![Version](https://img.shields.io/badge/version-2.2.0-brightgreen?style=for-the-badge)](https://github.com/Gtajisan/FARHAN-Shot)
[![Python](https://img.shields.io/badge/Python-3.6%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20%7C%20Termux-orange?style=for-the-badge&logo=linux&logoColor=white)](https://termux.com)
[![Root](https://img.shields.io/badge/Root-Required-red?style=for-the-badge&logo=superuser&logoColor=white)]()
[![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)](LICENSE)
[![Author](https://img.shields.io/badge/Author-Gtajisan-informational?style=for-the-badge&logo=github)](https://github.com/Gtajisan)

<br>

> **For educational and authorized penetration testing only.**
> Do **not** use on networks you do not own or have explicit written permission to test.
> The author assumes no responsibility for misuse of this tool.

<br>

[Features](#-features) •
[Requirements](#-requirements) •
[Installation](#-installation) •
[Usage](#-usage) •
[Commands](#-command-reference) •
[Examples](#-examples) •
[Troubleshooting](#-troubleshooting)

</div>

---

## Overview

**FARHAN-Shot** is a production-grade WPS security auditing tool built for penetration testers and security researchers. It operates entirely in **managed mode** — no monitor mode or packet injection required.

The tool automates three distinct attack vectors against WPS-enabled access points:

| Attack Vector | Method | Speed |
|:---|:---|:---|
| **Pixie Dust** | Offline PIN cracking via weak nonce RNG exploitation | Very Fast |
| **Online Bruteforce** | Systematic WPS PIN enumeration with session resume | Slow |
| **Push-Button (PBC)** | WPS push-button association without a PIN | Instant |

Built on top of `wpa_supplicant`, it runs natively on **Kali Linux**, **Debian-based** distros, and **Android via Termux** with root access.

---

## ✨ Features

<table>
<tr>
<td width="50%">

**Core Capabilities**
- 108+ WPS PIN generation algorithms
- Pixie Dust with 3-pass chipset-aware cracking
- Session-resumable online bruteforce
- WPS push-button connect (PBC) mode
- Static PIN database — 3,336 entries

</td>
<td width="50%">

**Usability**
- Auto-detects wireless interface
- Wi-Fi scanner with signal bars + vulnerability rating
- JSON credential export for scripting
- Color-coded output with `--no-color` fallback
- NetworkManager conflict detection

</td>
</tr>
<tr>
<td>

**Chipset Coverage**
- Ralink / MediaTek
- Broadcom
- Realtek
- Qualcomm Atheros

</td>
<td>

**Platform Support**
- Linux (all distros)
- Kali Linux (recommended)
- Android via Termux + root
- WSL (limited)

</td>
</tr>
</table>

---

## 📦 Requirements

| Dependency | Purpose | Install |
|:---|:---|:---|
| `Python 3.6+` | Runtime interpreter | `apt install python3` |
| `wpa_supplicant` | WPS handshake execution | `apt install wpasupplicant` |
| `pixiewps` | Offline Pixie Dust cracker | `apt install pixiewps` |
| `iw` | Wi-Fi interface scanning | `apt install iw` |
| Root / sudo | Raw socket and interface control | `sudo` or Termux root |

---

## 🚀 Installation

### Linux / Kali

```bash
sudo apt update && sudo apt install -y wpasupplicant pixiewps iw python3
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git
cd FARHAN-Shot
sudo python3 main.py --help
```

### Android / Termux (One-liner)

```bash
curl -sSf https://raw.githubusercontent.com/Gtajisan/FARHAN-Shot_Termux_installer/master/installer.sh | bash
```

### Android / Termux (Manual)

```bash
pkg update && pkg upgrade -y
pkg install root-repo -y
pkg install git tsu python wpa-supplicant pixiewps iw openssl -y
termux-setup-storage
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git
cd FARHAN-Shot
sudo python3 main.py -i wlan0 -K
```

### Update / Uninstall

```bash
# Update
cd FARHAN-Shot && git pull

# Uninstall
sudo rm -rf FARHAN-Shot
```

---

## ⚡ Quick Start

```bash
# Auto-detect interface → scan → pick target → Pixie Dust
sudo python3 main.py -K

# Specify interface explicitly
sudo python3 main.py -i wlan0 -K

# Attack a known BSSID directly (skip scan)
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K
```

> **Android pre-flight checklist**
> 1. Turn Wi-Fi **off** in system settings
> 2. Enable **Mobile Hotspot**
> 3. Enable **Location**
> 4. Run with root — `sudo` or `tsu`

---

## 📖 Command Reference

```
sudo python3 main.py [OPTIONS]
```

### Interface

| Flag | Description |
|:---|:---|
| `-i`, `--interface <iface>` | Wireless interface to use. Auto-detected if omitted. |

### Attack Modes

| Flag | Description |
|:---|:---|
| `-K`, `--pixie-dust` | Pixie Dust attack — offline PIN crack (recommended first) |
| `-B`, `--bruteforce` | Online WPS PIN bruteforce (11,000 combinations) |
| `--pbc` | WPS Push-Button Connect — no PIN required |

### Target Selection

| Flag | Description |
|:---|:---|
| `-b`, `--bssid <MAC>` | Target AP BSSID — skips interactive scan |
| `--ssid <name>` | SSID label for output display (informational) |

### PIN Control

| Flag | Description |
|:---|:---|
| `-p`, `--pin <PIN>` | Use a specific 4- or 8-digit PIN |
| `--all-pins` | Try every PIN from all 108+ algorithms |

### Scan Options

| Flag | Description |
|:---|:---|
| `--scan-only` | Display scan results and exit — no attack |
| `--channel <n>` | Filter scan to a specific Wi-Fi channel |
| `-r`, `--reverse-scan` | Reverse the network list order |

### Pixie Dust Options

| Flag | Description |
|:---|:---|
| `-F`, `--pixie-force` | Run `pixiewps` with `--force` (full PIN range) |
| `-X`, `--show-pixie-cmd` | Print the exact `pixiewps` command being used |

### Output & Logging

| Flag | Description |
|:---|:---|
| `-w`, `--write` | Save credentials to `reports/stored.txt` and `.csv` |
| `-o`, `--output <file.json>` | Append cracked credentials to a JSON file |
| `--no-color` | Strip ANSI codes — useful when piping to logs |

### Advanced

| Flag | Description |
|:---|:---|
| `-d`, `--delay <n>` | Delay `n` seconds between PIN attempts |
| `--timeout <seconds>` | Per-connection WPS timeout (default: `30`) |
| `-l`, `--loop` | Return to scan screen after each attempt |
| `-v`, `--verbose` | Show raw `wpa_supplicant` debug output |
| `--iface-down` | Bring interface down on exit |
| `--mtk-wifi` | Activate MediaTek Wi-Fi driver (some Android SoCs) |
| `--vuln-list <file>` | Custom vulnerable device list (default: `vulnwsc.txt`) |

---

## 💡 Examples

### Pixie Dust Attack

The fastest attack. Captures WPS crypto material and cracks the PIN **offline** using `pixiewps`. One handshake is all it needs.

```bash
# Basic — auto-detect interface, scan, pick target
sudo python3 main.py -K

# Specify interface
sudo python3 main.py -i wlan0 -K

# Target a known BSSID directly
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K

# Force full PIN range if normal run finds nothing
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K -F

# Show the exact pixiewps command (manual debugging)
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K -X

# Save result + export to JSON + 60s timeout
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K -w -o results.json --timeout 60
```

**Protocol flow:**

```
Device                       Target AP
  |                               |
  |-------- WPS M1 ------------->|
  |<------- WPS M2 --------------|   E-Nonce captured
  |-------- WPS M3 ------------->|
  |<------- WPS M4 --------------|   E-Hash1 + E-Hash2 captured
  |-------- WSC NACK ----------->|   Intentional abort
  |                               |
  |  pixiewps cracks PIN offline  |
  |  using captured nonce data    |
```

---

### Online Bruteforce

Tries all ~11,000 valid WPS PIN combinations. Slower, but effective on APs that are not Pixie Dust vulnerable.

```bash
# Start bruteforce from the beginning
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B

# Resume from a specific PIN
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B -p 5000

# Add 1-second delay to avoid WPS lockout
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B -d 1 -w
```

> **Session resume:** On `Ctrl+C`, the current PIN position is saved to `~/.FARHAN-Shot/sessions/<BSSID>.run`. On the next run with the same BSSID you will be offered the option to resume.

**Progress display:**
```
[i] [############........] 61.5% | #6750 | PIN 6750001 | elapsed 00:12:34 | ETA 00:07:51
```

---

### Scan Only

View all nearby WPS-enabled networks with signal strength, vendor, and vulnerability status — then exit.

```bash
# Scan all channels
sudo python3 main.py --scan-only

# Scan a specific channel
sudo python3 main.py --scan-only --channel 6

# Pipe-friendly output (no color)
sudo python3 main.py --scan-only --no-color > scan.txt
```

**Scan table color guide:**

| Color | Meaning |
|:---|:---|
| Green | Likely vulnerable — known algorithm, no WPS2 |
| Cyan | Algorithm known, WPS2 present (harder to crack) |
| Red | WPS locked or WPA3 — likely not worth attempting |
| Yellow | Already cracked — credential exists in `reports/` |
| White | Unknown OUI or generic algorithm only |

**Signal bar legend:**
```
[#####]  Excellent   > -50 dBm
[####.]  Good        -50 to -60 dBm
[###..]  Fair        -60 to -70 dBm
[##...]  Weak        -70 to -80 dBm
[#....]  Poor        < -80 dBm
```

---

### All-Pins Mode

Try every PIN produced by all 108+ registered algorithms. Useful when the OUI is unrecognised.

```bash
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF --all-pins
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF --all-pins -d 0.5 -w -o found.json
```

---

### JSON Export

Every cracked credential is appended to a structured JSON array.

```bash
sudo python3 main.py -i wlan0 -K -o /home/user/results.json
```

```json
[
  {
    "bssid": "AA:BB:CC:DD:EE:FF",
    "essid": "HomeNetwork",
    "wps_pin": "12345670",
    "wpa_psk": "MySecretPass123",
    "timestamp": "2025-05-11 14:32:01"
  }
]
```

---

### Loop Mode

Returns to the scan screen after each attack. Ideal for auditing multiple APs in sequence.

```bash
sudo python3 main.py -i wlan0 -K -l
sudo python3 main.py -i wlan0 -K -l -w -o audit.json
```

Press `Ctrl+C` and confirm with `y` to exit cleanly.

---

### Android / Termux

```bash
# Standard Pixie Dust
sudo python3 main.py -K

# MediaTek SoC (interface disappears when Wi-Fi disabled)
sudo python3 main.py -i wlan0 -K --mtk-wifi

# Bring interface down on exit (saves battery)
sudo python3 main.py -i wlan0 -K --iface-down

# Verbose — diagnose wpa_supplicant issues
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K -v
```

---

### Combined Real-World Examples

```bash
# Full audit — Pixie Dust, save TXT/CSV, export JSON, 60s timeout
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K -w -o audit.json --timeout 60

# Quiet log-friendly scan (no color, redirect to file)
sudo python3 main.py -i wlan0 --scan-only --no-color > scan_$(date +%F).txt

# Targeted bruteforce with delay and session saving
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B -d 2 -w

# Loop all APs — Pixie Dust + JSON export
sudo python3 main.py -i wlan0 -K -l -w -o session.json

# Channel 1 only — Pixie Dust, force mode, verbose
sudo python3 main.py -i wlan0 --channel 1 -K -F -v
```

---

## 🗺 Attack Flow

```
                    +---------------------------+
                    |      FARHAN-Shot v2.2.0   |
                    +-------------+-------------+
                                  |
                    +-------------v-------------+
                    |        iw dev scan        |
                    |      (WiFiScanner)        |
                    |  Discovers WPS networks   |
                    |  Color-codes by vuln.     |
                    +-------------+-------------+
                                  |
                         User selects target
                                  |
                    +-------------v-------------+
                    |      wpa_supplicant       |
                    |       WPS_REG cmd         |
                    |  M1 sent -> M2,M3,M4...   |
                    +------+----------+---------+
                           |          |
                     -K flag?       -B flag?
                       Yes            Yes
                           |          |
             +-------------v-+    +---v--------------+
             | pixiewps       |    |  Bruteforce loop |
             | offline crack  |    |  0000 -> 9999    |
             | E-Hash1/E-Hash2|    +---+--------------+
             +--------+-------+        |
                      |                |
                      +-------+--------+
                              |
                    +---------v---------+
                    |  Re-connect with  |
                    |  cracked PIN ->   |
                    |  retrieve WPA-PSK |
                    +---------+---------+
                              |
                    +---------v---------+
                    |  Print + Save     |
                    |  BSSID / SSID /   |
                    |  PIN / PSK / Time |
                    +-------------------+
```

---

## 🔧 Troubleshooting

<details>
<summary><b>RTNETLINK answers: Operation not possible due to RF-kill</b></summary>

The interface is blocked by rfkill:
```bash
sudo rfkill unblock wifi
```
</details>

<details>
<summary><b>Device or resource busy (-16)</b></summary>

NetworkManager is holding the interface:
```bash
sudo systemctl stop NetworkManager
# Re-run the tool, then restore:
sudo systemctl start NetworkManager
```
Alternatively, use `--iface-down` to let the tool manage the interface.
</details>

<details>
<summary><b>wpa_supplicant failed to create control socket</b></summary>

A stale process is running:
```bash
sudo pkill wpa_supplicant
# Wait 2 seconds, then re-run
```
</details>

<details>
<summary><b>pixiewps not found</b></summary>

```bash
# Debian / Kali
sudo apt install pixiewps

# Termux
pkg install pixiewps
```
</details>

<details>
<summary><b>Interface disappears on Android (MediaTek SoC)</b></summary>

```bash
sudo python3 main.py -i wlan0 -K --mtk-wifi
```
</details>

<details>
<summary><b>Pixie Dust collects data but finds no PIN</b></summary>

The AP may not be vulnerable, or nonces may have expired:
```bash
# Force full PIN range
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K -F

# Collect a fresh handshake with a longer timeout
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K --timeout 60
```
</details>

<details>
<summary><b>WPS lockout — WPS-AP-SETUP-LOCKED</b></summary>

The AP locked WPS after repeated attempts. The tool backs off automatically (60s → 120s → ... → 600s max). You can also switch to Pixie Dust, which requires only **one** handshake:
```bash
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K
```
</details>

<details>
<summary><b>No networks found in scan</b></summary>

```bash
# Toggle the interface and retry
sudo python3 main.py -i wlan0 --scan-only

# Android: disable system Wi-Fi → enable hotspot → enable location → retry
```
</details>

---

## 📸 Screenshots

<p align="center">
<img width="48%" src="https://i.postimg.cc/fbzJnQL6/Screenshot-20231026-084714-Termux.png"/>
&nbsp;
<img width="48%" src="https://i.postimg.cc/MKhWpDTR/Screenshot-20231029-202035-Termux.png"/>
</p>

---

## 🙏 Acknowledgements

| Contributor | Contribution |
|:---|:---|
| [DRYGDRYG](https://github.com/drygdryg) | Core OneShot architecture |
| [rofl0r](https://github.com/rofl0r) | Initial OneShot implementation |
| [Wiire](https://github.com/wiire-a) | `pixiewps` development |
| [fr0stb1rd](https://github.com/fr0stb1rd) | 3WiFi WPS PIN algorithms |
| Monohrom | Testing, bug reports, ideas |
| Mohammad Al Amin | Source contributions |
| **FARHAN-MUH-TASIM / Gtajisan** | FARHAN-Shot creation and all enhancements |

---

<div align="center">

**Follow & Support**

<a href="https://youtu.be/5janYQg1-Yw?si=jua2TI2c_k9slAkC">
  <img src="https://raw.githubusercontent.com/rahuldkjain/github-profile-readme-generator/master/src/images/icons/Social/youtube.svg" height="30" width="40"/>
</a>
&nbsp;
<a href="https://m.facebook.com/story.php?story_fbid=pfbid0EHHt7trGAv99XWDk1onVJ8XPTRZzv7KNfschNu7K9yjvo3Vh3jTLcxMPDkGm9D15l&id=100094924471568&mibextid=ZbWKwL">
  <img src="https://raw.githubusercontent.com/rahuldkjain/github-profile-readme-generator/master/src/images/icons/Social/facebook.svg" height="30" width="40"/>
</a>

<br><br>

<sub>Built for security professionals and researchers. Use responsibly.</sub>

<br>

![](https://img.shields.io/github/stars/Gtajisan/FARHAN-Shot?style=social)
&nbsp;
![](https://img.shields.io/github/forks/Gtajisan/FARHAN-Shot?style=social)

</div>
