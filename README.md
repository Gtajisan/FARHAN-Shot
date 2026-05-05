# FARHAN-Shot

### Advanced WPS Penetration Testing Tool

[![Python 3.6+](https://img.shields.io/badge/Python-3.6+-yellow.svg)](http://www.python.org/download/)
[![OS](https://img.shields.io/badge/Tested%20On-Linux%20%7C%20Android-yellowgreen.svg)](https://termux.com/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Termux%20%7C%20Kali%20%7C%20Linux-orange.svg)]()

> **Educational and Authorized Penetration Testing Only.**  
> Do NOT use on networks you do not own or have explicit permission to test.  
> The author is not responsible for any misuse.

---

## Features

- **Pixie Dust Attack** - Offline WPS attack without monitor mode
- **3WiFi Offline WPS PIN Generator** - Integrated PIN generation
- **Online WPS Bruteforce** - Full PIN space attack capability
- **Wi-Fi Scanner** - Advanced scanning with highlighting based on iw
- **Smart Bruteforce** - Intelligent PIN generation and testing
- **Session Resume** - Save and resume cracking sessions
- **Advanced Network Recon** - Fingerprinting and vendor detection
- **Rate Limit Bypass** - Evasion techniques for locked APs
- **Multi-Threaded Attacks** - Concurrent PIN testing
- **Comprehensive Router Database** - 100+ vulnerable router models
- **WPA2/WPA3 Cracking** - Handshake capture and dictionary attacks
- **HTML Report Generation** - Professional penetration test reports
- **Session Management** - Track and resume multiple sessions

## Requirements

- Python 3.6 and above
- Wpa supplicant
- Pixiewps
- iw
- Root access

## Installation

### One-Line Installer
```console
curl -sSf https://raw.githubusercontent.com/Gtajisan/FARHAN-Shot_Termux_installer/master/installer.sh | bash && 
curl -sL https://raw.githubusercontent.com/Gtajisan/FARHAN-Shot/refs/heads/dev/su.sh | bash && \
sudo rm -rf FARHAN-Shot && \
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git && \
chmod +x FARHAN-Shot/main.py
```

### Manual Installation
```console
pkg update && pkg upgrade -y
pkg install root-repo -y
pkg install git tsu python wpa-supplicant pixiewps iw openssl -y
termux-setup-storage
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git
chmod +x FARHAN-Shot/main.py
```

### Update
```console
(cd FARHAN-Shot && git pull)
python3 update.py
```

## Quick Start

### Basic Commands
```console
sudo python3 FARHAN-Shot/main.py --help
sudo python3 FARHAN-Shot/main.py -i wlan0 -K
sudo python3 FARHAN-Shot/main.py -i wlan0 -b <BSSID> -K
sudo python3 FARHAN-Shot/main.py -i wlan0 -b <BSSID> -B -p 1234
bash FARHAN-Shot.sh
```

---

## Complete Usage Guide

### Basic Operations

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py --help` | Show all help options |
| `sudo python3 main.py -i wlan0` | Scan for WPS-enabled networks |
| `sudo python3 main.py -i wlan0 -K` | Scan and auto-attack |
| `sudo python3 main.py -i wlan0 -b <BSSID> -K` | Attack specific BSSID |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B` | Full bruteforce attack |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -p 1234` | Bruteforce with PIN prefix |
| `sudo python3 main.py --pbc` | WPS Push Button Connect |

### Pixie Dust Attack

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -K` | Pixie Dust attack on all targets |
| `sudo python3 main.py -i wlan0 -b <BSSID> -K` | Pixie Dust on specific target |
| `sudo python3 main.py -i wlan0 -b <BSSID> -K -F` | Pixie Dust with force (full range) |
| `sudo python3 main.py -i wlan0 -b <BSSID> -K -X` | Pixie Dust with command display |

### Bruteforce Attack

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B` | Full PIN bruteforce |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -p 1234` | Start from PIN 1234 |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -d 5` | Bruteforce with 5s delay |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -g 5000` | Limit to 5000 attempts |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B --pin-limit 5000` | Test 5000 PIN patterns |

### Advanced Bruteforce Options

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -B --bruteforce-threads 8` | Use 8 threads |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -L` | Ignore WPS lock |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -M` | Change MAC each attempt |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B --recurring-delay 10:5` | Delay every 10 attempts |

### Dictionary Attack

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -da --wordlist /path/to/wordlist.txt` | Dictionary attack |
| `sudo python3 main.py -i wlan0 -da --wordlist rockyou.txt --dict-threads 8` | Multi-threaded dictionary |

### Online Bruteforce

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -ob` | Online bruteforce all targets |
| `sudo python3 main.py -i wlan0 -b <BSSID> -ob --max-attempts 10000` | Limited online bruteforce |

### Session Management

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -s session1` | Save session |
| `sudo python3 main.py -i wlan0 --resume-session session1` | Resume session |
| `sudo python3 main.py -i wlan0 --list-sessions` | List all sessions |

### Advanced Reconnaissance

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 --advanced-recon` | Network fingerprinting |
| `sudo python3 main.py -i wlan0 --detect-weak-algo` | Detect weak WPS algorithms |
| `sudo python3 main.py -i wlan0 --signal-analysis` | Signal strength analysis |
| `sudo python3 main.py -i wlan0 --detect-rate-limit` | Test rate limiting |
| `sudo python3 main.py -i wlan0 --check-vuln` | Check against vulnerability list |

### Evasion Techniques

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B --bypass-rate-limit` | Apply rate limit bypass |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B --spoof-mac` | Random MAC spoofing |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B --custom-mac AA:BB:CC:DD:EE:FF` | Use specific MAC |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B --channel-hop` | Channel hopping evasion |

### Timing Adjustments

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -d 1.5` | 1.5s delay between attempts |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -l 120` | 120s wait after lock |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -t 15` | 15s receive timeout |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -T 0.60` | M5/M7 timeout 0.60s |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -x 30` | Wait 30s after 10 failures |

### Reporting

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -K --html-report` | Generate HTML report |
| `sudo python3 main.py -i wlan0 -K --detailed-report` | Detailed metrics report |
| `sudo python3 main.py -i wlan0 -K --report-format csv` | CSV format report |
| `sudo python3 main.py -i wlan0 -K --report-dir ./reports` | Custom report directory |
| `sudo python3 main.py -i wlan0 -K --json-output results.json` | JSON output |
| `sudo python3 main.py -i wlan0 -K --csv-output results.csv` | CSV output |
| `sudo python3 main.py -i wlan0 -K --log-file activity.log` | Activity logging |

### PIN Generation Options

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -b <BSSID> -K --pin-algo default` | Default PIN algorithm |
| `sudo python3 main.py -i wlan0 -b <BSSID> -K --pin-algo pin_generation` | PIN generation mode |
| `sudo python3 main.py -i wlan0 -b <BSSID> -K --pin-algo mac_based` | MAC-based PINs |
| `sudo python3 main.py -i wlan0 -K --auto-vuln-list` | Auto-add cracked APs |

### System Options

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -K --iface-down` | Down interface on finish |
| `sudo python3 main.py -i wlan0 --mtk-wifi` | MediaTek Wi-Fi driver |
| `sudo python3 main.py -i wlan0 --handle-rfkill` | Auto-handle RF-kill |
| `sudo python3 main.py -i wlan0 --use-nm` | Use NetworkManager |
| `sudo python3 main.py -i wlan0 --dts` | Don't touch settings |
| `sudo python3 main.py -i wlan0 -l` | Run in loop mode |

### Output Options

| Command | Description |
| ------- | ----------- |
| `sudo python3 main.py -i wlan0 -K -v` | Verbose output |
| `sudo python3 main.py -i wlan0 -K --no-colors` | No colored output |
| `sudo python3 main.py -i wlan0 -r` | Reverse scan order |
| `sudo python3 main.py -i wlan0 -w` | Write credentials on success |

---

## Complete Examples

### Example 1: Basic Pixie Dust
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -K
```

### Example 2: Target Specific Network
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -K
```

### Example 3: Full Bruteforce
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -B
```

### Example 4: Start from Known PIN
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -B -p 1234
```

### Example 5: With Verbose and Save
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -K -v -w
```

### Example 6: Aggressive with Threading
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -B --bruteforce-threads 8 -d 0
```

### Example 7: Session Management
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -B -s mysession
```

### Example 8: Resume Session
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 --resume-session mysession
```

### Example 9: Evasion with MAC Spoofing
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -B -M --spoof-mac
```

### Example 10: Advanced Recon
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 --advanced-recon --detect-weak-algo
```

### Example 11: Comprehensive Report
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -K --html-report --detailed-report --report-dir ./reports
```

### Example 12: Dictionary Attack
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -da --wordlist ./wordlists/rockyou.txt --dict-threads 4
```

### Example 13: Pixie Dust with Force
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -K -F -X
```

### Example 14: Rate Limit Bypass
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -b 00:90:4C:C1:AC:21 -B --bypass-rate-limit --channel-hop
```

### Example 15: Loop Mode Scan
```console
cd FARHAN-Shot && sudo python3 main.py -i wlan0 -K -l
```

---

## Troubleshooting

### "RTNETLINK answers: Operation not possible due to RF-kill"
```console
sudo rfkill unblock wifi
```

### "Device or resource busy (-16)"
Try disabling Wi-Fi in the system settings and kill the Network manager:
```console
sudo killall wpa_supplicant NetworkManager
```
Or use the `--iface-down` argument.

### wlan0 disappears on Android MediaTek SoC
Use the `--mtk-wifi` flag:
```console
sudo python3 main.py -i wlan0 --mtk-wifi -K
```

---

## Notes

- **First turn off your Wifi**
- **Turn on Hotspot**
- **Turn on Location**

---

## Acknowledgements

### Special Thanks
<a href="#"><img title="FARHAN-MUH-TASIM" src="https://img.shields.io/badge/FARHAN MUH TASIM-black?style=for-the-badge&logo=FARHAN MUH TASIM"></a>

### Contributors
- `DRYGDRYG` - Real developer
- `rofl0r` - Initial implementation
- `Monohrom` - Testing and bug hunting
- `Wiire` - Pixiewps developer
- `Mohammad Al Amin` - Source and tool development
- `FARHAN-MUH-TASIM` - Creation and modification

---

## License

MIT License - Educational and authorized penetration testing only.

[![Python 3.6+](https://img.shields.io/badge/Python-3.6+-yellow.svg)](http://www.python.org/download/)
[![OS](https://img.shields.io/badge/Tested%20On-Linux%20%7C%20Android-yellowgreen.svg)](https://termux.com/)