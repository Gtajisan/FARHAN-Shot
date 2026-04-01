#!/usr/bin/env python3
"""
FARHAN-Shot — Demo / Info mode
Displays the tool banner, feature highlights, and database statistics
without requiring root privileges or a WiFi adapter.
"""

import os
import sys
import time

# ── Import from main.py (same directory) ──────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))

from main import (
    _load_banner,
    ok, err, warn, info, ask,
    green, red, cyan, blue, yellow, white, reset,
)

try:
    from colors import dark_green
except ImportError:
    dark_green = green


def _count_file_lines(path):
    try:
        with open(path) as f:
            return sum(1 for _ in f)
    except FileNotFoundError:
        return 0


def _show_features():
    features = [
        ("WPS PIN Algorithms",
         "pinJSR, pinDSL, pinZTE, pinHuawei, pinSercomm, pinRalink, pinTPLinkMac + more"),
        ("NULL PIN Attack",
         "Probes blank WPS PIN before bruteforce loop — catches many cheap routers"),
        ("Pixie Dust Attack",
         "Offline attack extracts PSK from ES/PKR nonces without online guessing"),
        ("Smart Bruteforce",
         "Half-by-half space bisection with adaptive timeout for distant APs"),
        ("WPA3 / SAE Detection",
         "Scanner identifies WPA3 networks and reports transition-mode APs"),
        ("WPS 1.0 Highlighting",
         "Vulnerable WPS 1.0 APs shown in dark green in the network table"),
        ("Network Manager Save",
         "Use -s / --save to add cracked credentials to nmcli or Android settings"),
        ("RF-Kill Handling",
         "Automatically unblocks WiFi adapter via rfkill on startup"),
        ("Android Support",
         "Toggles Android WiFi on/off; use --dts to skip (dont-touch-settings)"),
        ("Vuln DB",
         f"{_count_file_lines('vulnwsc.txt'):,} known-vulnerable router models (vulnwsc.txt)"),
        ("MAC→PIN DB",
         f"{_count_file_lines('pins.csv'):,} MAC-to-PIN mapping entries (pins.csv)"),
        ("Credential Logging",
         "Cracked PSKs written to store/FARHAN-Shot_crack_data.txt with timestamp"),
    ]

    col_w = 26
    print(f"\n{cyan}{'─' * 60}{reset}")
    print(f"{yellow}  Feature Highlights{reset}")
    print(f"{cyan}{'─' * 60}{reset}")
    for title, desc in features:
        print(f"  {green}{'•'}{reset} {white}{title:<{col_w}}{reset} {desc}")
    print(f"{cyan}{'─' * 60}{reset}\n")


def _show_usage():
    print(f"{cyan}  Quick-start examples:{reset}")
    examples = [
        ("Pixie Dust attack",
         "sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K"),
        ("NULL PIN attack",
         'sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -p ""'),
        ("Smart bruteforce + save creds",
         "sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B -s"),
        ("Interactive scan + clear screen",
         "sudo python3 main.py -i wlan0 -c"),
        ("Loop mode (keep scanning after success)",
         "sudo python3 main.py -i wlan0 -l -K"),
    ]
    for label, cmd in examples:
        print(f"  {yellow}# {label}{reset}")
        print(f"    {white}{cmd}{reset}\n")


def main():
    os.system('cls' if os.name == 'nt' else 'clear')
    print(_load_banner())
    _show_features()
    _show_usage()
    print(f"{info} This is demo mode — no adapter or root needed.")
    print(f"{warn} Always use FARHAN-Shot only on networks you own or have written permission to test.\n")


if __name__ == '__main__':
    main()
