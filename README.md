<div align="center">

# FARHAN-Shot

### Advanced WPS Penetration Testing Tool

[![Python 3.6+](https://img.shields.io/badge/Python-3.6+-yellow.svg)](http://www.python.org/download/)
[![OS](https://img.shields.io/badge/Tested%20On-Linux%20%7C%20Android-yellowgreen.svg)](https://termux.com/)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Termux%20%7C%20Kali%20%7C%20Linux-orange.svg)]()

<p align="center">
  <img src="https://user-images.githubusercontent.com/75953873/115979290-66309900-a55b-11eb-8259-4b125efc42bb.png" width="500"/>
</p>

> **Educational and Authorized Penetration Testing Only.**
> Do NOT use on networks you do not own or have explicit permission to test.
> The author is not responsible for any misuse.

---

</div>

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Troubleshooting](#troubleshooting)
- [Acknowledgements](#acknowledgements)

---

## Overview

**FARHAN-Shot** is an advanced WiFi penetration testing tool that performs WPS (Wi-Fi Protected Setup) attacks without requiring monitor mode. Based on the original OneShot 0.0.2 tool developed by rofl0r, FARHAN-Shot has been significantly enhanced with modern algorithms, expanded PIN databases, and improved attack strategies.

The tool leverages wpa_supplicant to conduct WPS attacks directly, making it more accessible for security researchers and penetration testers. It is primarily designed for use with Termux on Android devices but also works on Linux and Kali distributions.

---

## Features

### Core Attack Capabilities

| Feature | Description |
|---------|-------------|
| **Pixie Dust Attack** | Offline WPS attack that exploits weak random number generators in vulnerable Access Points. Does not require monitor mode. |
| **3WiFi PIN Generator** | Integrated offline WPS PIN generator based on the 3WiFi algorithm database. Supports 50+ vendor-specific algorithms. |
| **Online WPS Bruteforce** | Smart sequential half-PIN bruteforce with rate-limit handling for attempting PIN combinations. |
| **PIN Database** | CSV database with 5000+ known default PINs matched by MAC OUI prefix. |

### Advanced Features

| Feature | Description |
|---------|-------------|
| **WPS State Classifier** | Detects WPS status per Access Point (enabled/disabled/locked/rate-limited/PBC-mode). |
| **Router Behavior Analysis** | Classifies AP as safe/weak/patched based on WPS handshake behavior. |
| **Pixie Dust Susceptibility** | Detects modern RNG weaknesses and nonce vulnerabilities per Access Point. |
| **Wi-Fi Scanner** | Color-coded scanner highlighting vulnerable, locked, and previously stored networks. |
| **No Brute-force by Default** | Targeted attacks first—brute-force only when explicitly enabled. |
| **Structured Logging** | Detailed error and debug logs for diagnosing handshake failures. |
| **Android/Termux Support** | Native Termux integration with MediaTek Wi-Fi driver support. |
| **Result Saving** | Automatically saves cracked credentials to .txt and .csv report files. |

### Supported PIN Algorithms

The tool includes support for the following PIN generation algorithms:

- **MAC-based algorithms**: pin24, pin28, pin32, pin36, pin40, pin44, pin48
- **Vendor-specific algorithms**: D-Link, ASUS, Airocon, Cisco, Broadcom, Realtek, TP-Link, Netgear, Belkin, Thomson, Arris, TrendNet, EasyBox
- **Bit manipulation variants**: Reverse-byte, reverse-nibble, reverse-bits
- **NIC arithmetic**: InvNIC, NIC*2, NIC*3
- **OUI/NIC operations**: OUI+NIC, OUI-NIC, OUI^NIC
- **DSL engine algorithms**: Belkin, EasyBox DSL, Livebox Arcadyan
- **Extended bit-range variants**: 36-bit, 40-bit, 44-bit, 48-bit

---

## Requirements

### Software Dependencies

| Requirement | Version | Description |
|-------------|---------|-------------|
| Python | 3.6+ | Core runtime environment |
| wpa_supplicant | Latest | Network authentication tool |
| Pixiewps | Latest | Pixie Dust attack implementation |
| iw | Latest | Wireless configuration tool |

### Hardware Requirements

| Requirement | Description |
|-------------|-------------|
| Wireless Interface | Compatible Wi-Fi adapter supporting injection |
| Root Access | Required for all operations |

### Platform Support

| Platform | Status | Notes |
|----------|--------|-------|
| Termux (Android) | Fully Supported | With MediaTek Wi-Fi driver support |
| Kali Linux | Fully Supported | Full feature compatibility |
| Linux (General) | Fully Supported | Requires wireless tools installed |

---

## Installation

### Quick One-Line Installation (Termux)

```console
curl -sSf https://raw.githubusercontent.com/Gtajisan/FARHAN-Shot_Termux_installer/master/installer.sh | bash
```

### Manual Installation (Termux)

```console
# Update and install required packages
pkg update && pkg upgrade -y
pkg install root-repo -y
pkg install git tsu python wpa-supplicant pixiewps iw openssl -y

# Request storage permissions
termux-setup-storage

# Clone the repository
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git
chmod +x FARHAN-Shot/main.py
```

### Manual Installation (Kali/Linux)

```console
# Install required packages
sudo apt update && sudo apt upgrade -y
sudo apt install git python3 wpasupplicant pixiewps iw

# Clone the repository
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git
cd FARHAN-Shot
chmod +x main.py
```

### Update Instructions

To update FARHAN-Shot to the latest version:

```console
cd FARHAN-Shot && git pull
```

Or use the built-in update script:

```console
python3 update.py
```

---

## Usage

### Basic Commands

| Command | Description |
|---------|-------------|
| `sudo python3 FARHAN-Shot/main.py --help` | Show all available options |
| `sudo python3 FARHAN-Shot/main.py -i wlan0 -K` | Scan and auto-attack vulnerable networks |
| `sudo python3 FARHAN-Shot/main.py -i wlan0 -b <BSSID> -K` | Attack specific Access Point with Pixie Dust |
| `sudo python3 FARHAN-Shot/main.py -i wlan0 -b <BSSID> -B -p 1234` | Bruteforce with PIN prefix |

### Command-Line Options

#### Required Arguments

| Option | Description |
|--------|-------------|
| `-i, --interface=<wlan0>` | Wireless interface name to use |

#### Attack Options

| Option | Description |
|--------|-------------|
| `-b, --bssid=<mac>` | Target Access Point BSSID |
| `-p, --pin=<wps pin>` | Use specific WPS PIN (4 or 8 digits) |
| `-K, --pixie-dust` | Execute Pixie Dust attack |
| `-B, --bruteforce` | Execute online bruteforce attack |
| `--pbc` | WPS Push Button Configuration mode |

#### Advanced Options

| Option | Description |
|--------|-------------|
| `-d, --delay=<n>` | Delay between PIN attempts in seconds |
| `-w, --write` | Save credentials to file on success |
| `-F, --pixie-force` | Force Pixiewps with extended seed range |
| `-X, --show-pixie-cmd` | Always display Pixiewps command |
| `--vuln-list=<filename>` | Custom vulnerable devices list |
| `--iface-down` | Disable interface when finished |
| `-l, --loop` | Run in continuous loop mode |
| `-r, --reverse-scan` | Reverse network scan order |
| `--mtk-wifi` | Enable MediaTek Wi-Fi driver |
| `-v, --verbose` | Enable verbose output |

### Usage Examples

#### Example 1: Scan and Attack

```console
sudo python3 FARHAN-Shot/main.py -i wlan0 -K
```

This command will scan for available networks and automatically attack any vulnerable Access Points detected.

#### Example 2: Targeted Pixie Dust Attack

```console
sudo python3 FARHAN-Shot/main.py -i wlan0 -b 00:90:4C:C1:AC:21 -K
```

Replace the BSSID with your target Access Point's MAC address.

#### Example 3: Bruteforce with PIN Prefix

```console
sudo python3 FARHAN-Shot/main.py -i wlan0 -b 00:90:4C:C1:AC:21 -B -p 1234
```

Start bruteforce attack using PIN prefix "1234" to reduce search space.

#### Example 4: Extended Pixie Dust Attack

```console
sudo python3 FARHAN-Shot/main.py -i wlan0 -b 00:90:4C:C1:AC:21 -K -F
```

Use the -F flag when the standard attack fails but the AP shows "might be vulnerable" status.

#### Example 5: Using Bash Launcher

```console
bash FARHAN-Shot.sh
```

### Important Notes

Before running the tool, ensure the following:

1. **Turn off your Wi-Fi** - Disable any existing Wi-Fi connection
2. **Turn on Hotspot** - Some Android devices require this
3. **Enable Location** - Required for Wi-Fi scanning on modern Android devices
4. **Stay close to target** - For stronger signal and better handshake capture

---

## Troubleshooting

### Common Issues and Solutions

#### Issue: "RTNETLINK answers: Operation not possible due to RF-kill"

**Solution:**
```console
sudo rfkill unblock wifi
```

#### Issue: "Device or resource busy (-16)"

**Solution:**
Disable Wi-Fi in system settings and kill Network Manager:
```console
sudo airmon-ng check kill
```

Or use the built-in interface shutdown:
```console
sudo python3 FARHAN-Shot/main.py -i wlan0 --iface-down -K
```

#### Issue: MediaTek SoC Wi-Fi Adapter Disappears

**Solution:**
Use the MediaTek Wi-Fi driver flag:
```console
sudo python3 FARHAN-Shot/main.py --mtk-wifi -i wlan0 -K
```

#### Issue: Pixie Dust Attack Fails

**Solution:**
Try these steps in order:

1. **Move closer to the AP** - For stronger signal
2. **Re-run with -K** - Collect fresh nonce data
3. **Try with -F flag** - Force wider seed range:

```console
sudo python3 FARHAN-Shot/main.py -i wlan0 -b <BSSID> -K -F
```

4. **Check for missing fields** - The tool will indicate which cryptographic values were not captured

#### Issue: WPS Lock Detected

**Solution:**
Wait for the lockout period (usually 1-5 minutes) before retrying. Some routers lock for longer periods after multiple failed attempts.

### Understanding Attack Status Messages

| Message | Meaning | Action Required |
|---------|---------|-----------------|
| "WSC NACK received" | PIN was rejected by AP | Try a different PIN |
| "Handshake reached M4" | Partial data captured | Retry with --force |
| "E-Hash1/E-Hash2 captured" | Success likely | Wait for PIN recovery |
| "AP might be vulnerable" | Weak RNG detected | Use -F flag |
| "PIN not found" | Strong RNG or locked | Try bruteforce |
| "Missing PKE/PKR/E-Nonce" | Incomplete handshake | Re-run scan closer to AP |

---

## Pixie Dust Attack Workflow

### How Pixie Dust Works

1. **Handshake Initiation**: The tool connects to the target AP and initiates a WPS handshake
2. **Nonce Capture**: During the M1-M7 exchange, the AP reveals cryptographic nonces
3. **Pixiewps Processing**: Captured values (E-Hash1, E-Hash2, PKE, E-Nonce, AuthKey) are fed to pixiewps
4. **PIN Recovery**: If the AP's RNG is weak or predictable, pixiewps cracks the WPS PIN offline
5. **Credential Extraction**: With the recovered PIN, the tool reconnects to retrieve the full WPA2 passphrase

### When Pixie Dust Succeeds

Pixie Dust attacks are most effective against:

- Older routers with known weak RNG implementations
- Specific chipset vendors with documented vulnerabilities
- Routers that have not been firmware-updated
- Access Points showing "might be vulnerable" status

### When to Use Bruteforce

Consider bruteforce when:

- Pixie Dust attack fails on a vulnerable-looking AP
- The AP is not in the known PIN database
- Multiple WPS attempts are needed
- The target AP has a simple default PIN pattern

---

## Understanding WPS State Classification

The tool can detect the following WPS states per Access Point:

| State | Color Code | Description |
|-------|------------|-------------|
| Vulnerable | Green | Known to be susceptible to Pixie Dust |
| Locked | Red | WPS is locked or rate-limited |
| Stored | Yellow | Previously cracked (in database) |
| Unknown | Default | No classification available |

---

## Reports and Logging

### Automatic Report Generation

Successful attacks automatically save credentials to:

- `store/FARHAN-Shot_crack_data.txt` - Human-readable format
- `reports/stored.txt` - Legacy text format
- `reports/stored.csv` - Spreadsheet-compatible format

### Session Persistence

Bruteforce sessions are saved to:
- `~/.FARHAN-Shot/sessions/<BSSID>.run` - Resume interrupted sessions

### Debug Logging

Enable verbose mode for detailed troubleshooting:
```console
sudo python3 FARHAN-Shot/main.py -i wlan0 -K -v
```

---

## Security Considerations

### Ethical Usage

FARHAN-Shot is designed exclusively for:

- **Authorized penetration testing** with explicit written permission
- **Security research** and educational purposes
- **Personal network security auditing** on networks you own
- **Red team exercises** within scope of engagement

### Legal Disclaimer

**IMPORTANT**: Unauthorized access to computer systems is illegal in most jurisdictions. This tool should only be used on networks you own or have explicit permission to test. The developers assume no liability for misuse of this tool.

### Best Practices

1. Always obtain written authorization before testing
2. Document all testing activities and findings
3. Report vulnerabilities responsibly to affected parties
4. Use findings to improve network security, not exploit it

---

## Acknowledgements

### Original Developers

- **rofl0r** - Initial OneShot implementation
- **Wiire** - Pixiewps developer

### Contributors

- **DRYGDRYG** - Core development and algorithm implementation
- **Monohrom** - Testing, bug reporting, and feature suggestions
- **Mohammad Al Amin** - Source code and tool development
- **FARHAN-MUH-TASIM** - Project creation and modifications
- **3WiFi Project** - PIN algorithm database

### Special Thanks

<a href="#"><img title="FARHAN-MUH-TASIM" src="https://img.shields.io/badge/FARHAN%20MUH%20TASIM-black?style=for-the-badge&logo=FARHAN%20MUH%20TASIM"></a>

---

## Links and Support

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

### Screenshots

<br>
<p align="center">
<img width="50%" src="https://i.postimg.cc/fbzJnQL6/Screenshot-20231026-084714-Termux.png"/>
<img width="46%" src="https://i.postimg.cc/MKhWpDTR/Screenshot-20231029-202035-Termux.png"/>
</p>

---

<div align="center">

**Version**: 2.0.1
**License**: GPL-3.0
**GitHub**: https://github.com/Gtajisan/FARHAN-Shot

</div>
