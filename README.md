<div align="center">

```
███████╗ █████╗ ██████╗ ██╗  ██╗ █████╗ ███╗   ██╗      ███████╗██╗  ██╗ ██████╗ ████████╗
██╔════╝██╔══██╗██╔══██╗██║  ██║██╔══██╗████╗  ██║      ██╔════╝██║  ██║██╔═══██╗╚══██╔══╝
█████╗  ███████║██████╔╝███████║███████║██╔██╗ ██║█████╗███████╗███████║██║   ██║   ██║   
██╔══╝  ██╔══██║██╔══██╗██╔══██║██╔══██║██║╚██╗██║╚════╝╚════██║██╔══██║██║   ██║   ██║   
██║     ██║  ██║██║  ██║██║  ██║██║  ██║██║ ╚████║      ███████║██║  ██║╚██████╔╝   ██║   
╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝      ╚══════╝╚═╝  ╚═╝ ╚═════╝    ╚═╝   
```

**FARHAN-Shot v2.3.0** — Advanced WPS Penetration Testing Framework

[![Version](https://img.shields.io/badge/version-2.3.0-brightgreen)](https://github.com/Gtajisan/FARHAN-Shot)
[![Python](https://img.shields.io/badge/python-3.6%2B-blue)](https://python.org)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Kali%20%7C%20Termux-orange)](https://termux.com)
[![License](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)
[![Author](https://img.shields.io/badge/author-Gtajisan-informational)](https://github.com/Gtajisan)

</div>

---

## Overview

**FARHAN-Shot** is a WPS security auditing tool built for penetration testers and security researchers. It runs in **managed mode** — no monitor mode or packet injection required — and works on Linux, Kali, and Android via Termux.

It automates three attack vectors against WPS-enabled access points:

| Attack | Description |
|---|---|
| **Pixie Dust** (`-K`) | Offline PIN cracking via weak nonce RNG — very fast, one handshake |
| **Bruteforce** (`-B`) | Systematic enumeration of all ~11,000 valid WPS PINs |
| **Push-Button** (`--pbc`) | WPS PBC association — no PIN required |

Powered by `wpa_supplicant` and `pixiewps`, with 108+ PIN algorithms and a 3,336-entry static PIN database.

> **For authorized testing only.** Only use on networks you own or have explicit written permission to test. The author assumes no responsibility for misuse.

---

## Requirements

| Dependency | Install |
|---|---|
| Python 3.6+ | `apt install python3` |
| wpa_supplicant | `apt install wpasupplicant` |
| pixiewps | `apt install pixiewps` |
| iw | `apt install iw` |
| Root / sudo | Required for interface control |

---

## Installation

### Linux / Kali

```bash
sudo apt update && sudo apt install -y wpasupplicant pixiewps iw python3
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git
cd FARHAN-Shot
sudo python3 main.py --help
```

### Android / Termux — One-liner

```bash
curl -sSf https://raw.githubusercontent.com/Gtajisan/FARHAN-Shot_Termux_installer/master/installer.sh | bash
```

### Android / Termux — Manual

```bash
pkg update && pkg upgrade -y
pkg install root-repo git tsu python wpa-supplicant pixiewps iw openssl -y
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

## Usage

```bash
sudo python3 main.py [OPTIONS]
```

**Scan nearby WPS networks and auto-attack:**
```bash
sudo python3 main.py -K
```

**Specify your wireless interface:**
```bash
sudo python3 main.py -i wlan0 -K
```

**Target a known BSSID directly (skip scan):**
```bash
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K
```

**Bruteforce:**
```bash
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B
```

**Scan only — no attack:**
```bash
sudo python3 main.py --scan-only
```

**Save results to file:**
```bash
sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K -w -o results.json
```

> **Android pre-flight:** Turn Wi-Fi off in system settings → enable Mobile Hotspot → enable Location → run with root (`sudo` or `tsu`).

---

## Command Reference

| Flag | Description |
|---|---|
| `-i`, `--interface` | Wireless interface (auto-detected if omitted) |
| `-b`, `--bssid` | Target AP MAC address — skips interactive scan |
| `-K`, `--pixie-dust` | Pixie Dust attack (recommended first) |
| `-B`, `--bruteforce` | Online WPS PIN bruteforce |
| `--pbc` | WPS Push-Button Connect |
| `-p`, `--pin` | Use a specific 4- or 8-digit PIN |
| `--all-pins` | Try every PIN from all 108+ algorithms |
| `--scan-only` | Show scan results and exit |
| `--channel` | Filter scan to a specific Wi-Fi channel |
| `-F`, `--pixie-force` | Run pixiewps with `--force` (full PIN range) |
| `-X`, `--show-pixie-cmd` | Print the exact pixiewps command used |
| `-w`, `--write` | Save credentials to `reports/stored.txt` and `.csv` |
| `-o`, `--output` | Append cracked credentials to a JSON file |
| `-d`, `--delay` | Delay (seconds) between PIN attempts |
| `--timeout` | Per-connection WPS timeout (default: 30s) |
| `-l`, `--loop` | Return to scan after each attempt |
| `-v`, `--verbose` | Show raw wpa_supplicant debug output |
| `--no-color` | Strip ANSI colors (useful when piping output) |
| `--mtk-wifi` | Activate MediaTek Wi-Fi driver (some Android SoCs) |
| `--iface-down` | Bring interface down on exit |

---

## Troubleshooting

| Problem | Fix |
|---|---|
| RF-kill blocked | `sudo rfkill unblock wifi` |
| Device or resource busy (-16) | `sudo systemctl stop NetworkManager` then retry |
| wpa_supplicant control socket error | `sudo pkill wpa_supplicant` then retry |
| pixiewps not found | `sudo apt install pixiewps` / `pkg install pixiewps` |
| Interface disappears (MediaTek SoC) | Add `--mtk-wifi` flag |
| Pixie Dust collects data but no PIN found | Try `-F` flag or increase `--timeout 60` |
| WPS lockout | Tool backs off automatically; switch to `-K` (one handshake only) |
| No networks found | Toggle interface: `sudo python3 main.py -i wlan0 --scan-only` |

---

## Screenshots

<p align="center">
<img width="48%" src="https://i.postimg.cc/fbzJnQL6/Screenshot-20231026-084714-Termux.png"/>
&nbsp;
<img width="48%" src="https://i.postimg.cc/MKhWpDTR/Screenshot-20231029-202035-Termux.png"/>
</p>

---

## Acknowledgements

| Name | Contribution |
|---|---|
| [DRYGDRYG](https://github.com/drygdryg) | Core OneShot architecture |
| [rofl0r](https://github.com/rofl0r) | Initial OneShot implementation |
| [Wiire](https://github.com/wiire-a) | pixiewps development |
| [fr0stb1rd](https://github.com/fr0stb1rd) | 3WiFi WPS PIN algorithms |
| Monohrom | Testing and bug reports |
| Mohammad Al Amin | Source contributions |
| **FARHAN-MUH-TASIM / Gtajisan** | FARHAN-Shot — creation and all enhancements |

---

<div align="center">

<a href="https://youtu.be/5janYQg1-Yw?si=jua2TI2c_k9slAkC">
  <img src="https://raw.githubusercontent.com/rahuldkjain/github-profile-readme-generator/master/src/images/icons/Social/youtube.svg" height="30" width="40"/>
</a>
&nbsp;
<a href="https://m.facebook.com/story.php?story_fbid=pfbid0EHHt7trGAv99XWDk1onVJ8XPTRZzv7KNfschNu7K9yjvo3Vh3jTLcxMPDkGm9D15l&id=100094924471568&mibextid=ZbWKwL">
  <img src="https://raw.githubusercontent.com/rahuldkjain/github-profile-readme-generator/master/src/images/icons/Social/facebook.svg" height="30" width="40"/>
</a>

<br><br>

![](https://img.shields.io/github/stars/Gtajisan/FARHAN-Shot?style=social)
&nbsp;
![](https://img.shields.io/github/forks/Gtajisan/FARHAN-Shot?style=social)

<sub>Built for security professionals and researchers. Use responsibly.</sub>

</div>
