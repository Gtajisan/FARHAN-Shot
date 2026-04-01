# FARHAN-Shot

**Watch YouTube / Facebook**
<a href="https://youtu.be/5janYQg1-Yw?si=jua2TI2c_k9slAkC" target="blank"><img align="center" src="https://raw.githubusercontent.com/rahuldkjain/github-profile-readme-generator/master/src/images/icons/Social/youtube.svg" alt="zerox-farhan" height="30" width="40" /></a>
<a href="https://m.facebook.com/story.php?story_fbid=pfbid0EHHt7trGAv99XWDk1onVJ8XPTRZzv7KNfschNu7K9yjvo3Vh3jTLcxMPDkGm9D15l&id=100094924471568&mibextid=ZbWKwL" target="blank"><img align="center" src="https://raw.githubusercontent.com/rahuldkjain/github-profile-readme-generator/master/src/images/icons/Social/facebook.svg" alt="farhan muh tasim" height="30" width="40" /></a>
<a href="https://www.mediafire.com/file/ol1bgomiymum5yu/Termux_0.118.0%252Bbe66cff.apk/file" target="blank"><img align="center" src="https://i.postimg.cc/2jHrxZfH/images.png" alt="termux" height="30" width="40" /></a>

<p align="center"><img src="https://user-images.githubusercontent.com/75953873/115979290-66309900-a55b-11eb-8259-4b125efc42bb.png"></p>

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-yellow.svg)](http://www.python.org/download/)
[![OS](https://img.shields.io/badge/Tested%20On-Linux%20%7C%20Android-yellowgreen.svg)](https://termux.com/)

---

## Overview

**FARHAN-Shot** is an enhanced WiFi WPS security assessment tool built on top of the [OneShot 0.0.2](https://github.com/rofl0r/oneshot) framework, extended with features from [OneShot-Extended](https://github.com/chickendrop89/OneShot-Extended).

It performs [Pixie Dust attacks](https://forums.kali.org/showthread.php?24286-WPS-Pixie-Dust-Attack-Offline-WPS-Attack) and smart WPS PIN bruteforce **without requiring monitor mode**, making it ideal for Termux and embedded Linux environments.

---

## Features

- **Pixie Dust attack** — offline WPS attack extracting the PSK from ES/PKR nonces
- **Smart online WPS bruteforce** — half-by-half PIN space bisection with adaptive timeouts
- **NULL PIN attack** — probes a blank WPS PIN first; many cheap routers accept it instantly
- **Integrated WPS PIN generator** — 3WiFi-compatible algorithms plus 5 new vendor algorithms:
  - `pinZTE` — XOR of last 4 MAC bytes with magic constant
  - `pinHuawei` — nibble-XOR accumulation (HG series)
  - `pinSercomm` — rotated NIC bytes × prime 17
  - `pinRalink` / `pinTPLinkMac` — symmetric byte-pair XOR / weighted positional sum
- **WPA3 / SAE detection** — scanner identifies WPA3 and WPA2/WPA3-transition APs
- **WPS 1.0 highlighting** — networks with WPS 1.0 shown in dark green (higher risk)
- **Expanded vulnerability database** — 647 known-vulnerable router models (`vulnwsc.txt`)
- **Expanded MAC→PIN database** — 3,635 MAC-to-PIN mapping entries (`pins.csv`)
- **Device name matching** — vuln-DB check searches both model string AND device name
- **Network manager save** (`-s` / `--save`) — add cracked credentials to nmcli or Android
- **RF-Kill auto-unblock** — automatically runs `rfkill unblock wifi` on startup
- **Android support** — disables/enables Android WiFi around the attack; use `--dts` to skip
- **Credential logging** — cracked PSKs saved to `store/FARHAN-Shot_crack_data.txt`
- **Color-coded output** — green/red/cyan/yellow status indicators for at-a-glance feedback

---

## Requirements

- Python **3.9** and above
- [wpa_supplicant](https://www.w1.fi/wpa_supplicant/)
- [pixiewps](https://github.com/wiire-a/pixiewps)
- [iw](https://wireless.wiki.kernel.org/en/users/documentation/iw)
- Root / sudo access

---

## Installation

### One-line installer (Termux / Linux)

```console
curl -sSf https://raw.githubusercontent.com/Gtajisan/FARHAN-Shot_Termux_installer/master/installer.sh | bash && \
curl -sL https://raw.githubusercontent.com/Gtajisan/Termux-fix/main/fix_sudo.sh | bash && \
sudo rm -rf FARHAN-Shot && \
git clone --depth 1 https://github.com/Gtajisan/FARHAN-Shot.git && \
chmod +x FARHAN-Shot/main.py
```

### Manual (Termux)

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
# Git pull
(cd FARHAN-Shot && git pull)

# Or use the bundled updater
python3 update.py
```

### Uninstall

```console
sudo rm -rf FARHAN-Shot
```

---

## Usage

```
sudo python3 main.py -i <interface> [options]
```

### Basic options

| Command | Description |
|---------|-------------|
| `sudo python3 main.py --help` | Show full help |
| `sudo python3 main.py -i wlan0 -K` | Scan and auto Pixie Dust attack |
| `sudo python3 main.py -i wlan0 -b <BSSID> -K` | Pixie Dust on specific AP |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B` | Smart bruteforce |
| `sudo python3 main.py -i wlan0 -b <BSSID> -p ""` | NULL PIN attack |
| `sudo python3 main.py -i wlan0 -b <BSSID> -B -s` | Bruteforce + save to network manager |
| `sudo python3 main.py -i wlan0 -c` | Interactive scan with screen-clear |
| `sudo python3 main.py -i wlan0 -l -K` | Loop mode (re-scan after each attack) |

### All arguments

```
Required:
    -i, --interface=<wlan0>  : Wireless interface name

Optional:
    -b, --bssid=<MAC>        : BSSID of the target AP
    -p, --pin=<PIN>          : Use specific PIN (use "" for NULL PIN attack)
    -K, --pixie-dust         : Run Pixie Dust attack
    -B, --bruteforce         : Run online bruteforce attack
    --push-button-connect    : WPS push-button connection

Advanced:
    -d, --delay=<n>          : Delay between PIN attempts [0]
    -w, --write              : Save cracked credentials to file
    -s, --save               : Save cracked credentials to network manager
    -c, --clear              : Clear terminal before each scan
    --dts                    : Do NOT toggle Android Wi-Fi (dont-touch-settings)
    -F, --pixie-force        : Run pixiewps with --force flag
    -X, --show-pixie-cmd     : Always print the pixiewps command
    --vuln-list=<file>       : Custom vulnerable-devices file [vulnwsc.txt]
    --iface-down             : Bring interface down after attack
    -l, --loop               : Run in a loop
    -r, --reverse-scan       : Reverse network list order
    --mtk-wifi               : Enable MediaTek Wi-Fi driver on startup
    -v, --verbose            : Verbose output
```

---

## Termux / Android Setup Notes

1. Turn off your WiFi in system settings before starting.
2. Enable your hotspot so the adapter is visible.
3. Enable Location (required by Android for WiFi scanning).
4. Run with `tsu` (Termux sudo) if `sudo` is unavailable.

---

## Screenshots

<br>
<p align="center">
<img width="50%" src="https://i.postimg.cc/fbzJnQL6/Screenshot-20231026-084714-Termux.png"/>
<img width="46%" src="https://i.postimg.cc/MKhWpDTR/Screenshot-20231029-202035-Termux.png"/>
</p>

---

## Troubleshooting

**"RTNETLINK answers: Operation not possible due to RF-kill"**  
FARHAN-Shot now unblocks WiFi automatically. If it still fails, run manually:
```console
sudo rfkill unblock wifi
```

**"Device or resource busy (-16)"**  
Disable WiFi in system settings and kill NetworkManager, or use:
```console
sudo python3 main.py -i wlan0 --iface-down -K
```

**wlan0 disappears when WiFi is disabled (MediaTek SoC)**  
Use the `--mtk-wifi` flag to activate the MediaTek driver:
```console
sudo python3 main.py -i wlan0 --mtk-wifi -K
```

**Android: don't want FARHAN-Shot to toggle WiFi**  
Use `--dts` (dont-touch-settings):
```console
sudo python3 main.py -i wlan0 --dts -K
```

---

## Installer / Launcher

[FARHAN-Shot_Termux_installer](https://github.com/Gtajisan/FARHAN-Shot_Termux_installer)

---

## Acknowledgements

- **FARHAN-MUH-TASIM** — creator and maintainer of FARHAN-Shot
- **Mohammad Al Amin** — source and tool development
- **chickendrop89** — [OneShot-Extended](https://github.com/chickendrop89/OneShot-Extended) enhancements (WPA3 detection, WPS version display, network-manager save, --dts, --clear, expanded databases)
- **DRYGDRYG** — original OneShot Python rewrite
- **rofl0r** — initial OneShot 0.0.2 implementation
- **Monohrom** — testing, bug reports, and ideas
- **Wiire** — [pixiewps](https://github.com/wiire-a/pixiewps)

---

<a href="#"><img title="FARHAN-MUH-TASIM" src="https://img.shields.io/badge/FARHAN MUH TASIM-black?style=for-the-badge&logo=FARHAN MUH TASIM"></a>

**Thanks for using FARHAN-Shot!**
