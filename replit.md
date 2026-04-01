# Overview

FARHAN-Shot is a WiFi security assessment tool built on top of the OneShot WPS PIN attack framework, enhanced with features from OneShot-Extended (https://github.com/chickendrop89/OneShot-Extended). This Python-based application is designed for ethical security testing of WiFi networks with WPS (WiFi Protected Setup) enabled. It performs Pixie Dust attacks, smart bruteforce, and NULL PIN probing without monitor mode. Features include color-coded terminal output, a database of 647 known-vulnerable router models, 3,635 MAC-to-PIN entries, WPA3/SAE detection, WPS 1.0 highlighting, network-manager credential saving, RF-Kill auto-unblock, and Android WiFi toggle support.

# User Preferences

Preferred communication style: Simple, everyday language.

# System Architecture

## Application Structure

**Problem:** Need a lightweight, terminal-based security assessment tool that can run in constrained environments
**Solution:** Single-script Python application with modular color support
**Rationale:** Simple file structure makes the tool portable and easy to deploy on various systems including Replit

The application follows a flat file structure:
- `main.py` — Core application logic and attack orchestration (monolithic, ~2270 lines)
- `demo.py` — Demonstration mode: shows banner, feature highlights, and database stats (no root needed)
- `colors.py` — ANSI color codes library for terminal styling (includes `dark_green`)
- `vulnwsc.txt` — Database of 647 vulnerable router models
- `pins.csv` — 3,635 MAC→WPS PIN mapping entries

## Terminal Interface Design

**Problem:** Need clear visual feedback during security testing operations
**Solution:** ANSI color-coded output system with predefined status indicators
**Rationale:** Color coding improves readability and helps users quickly identify success, errors, and warnings

Status indicators implemented:
- `ok` (green) — Successful operations
- `err` (red) — Errors and failures
- `ask` (cyan) — User input prompts
- `info` (blue) — Informational messages
- `warn` (yellow) — Warnings
- `p_status` (green) — Progress indicators
- `dark_green` — Used for WPS 1.0 network highlighting (high-risk / high-success targets)

## Data Persistence

**Problem:** Need to store successfully cracked WiFi credentials for later reference
**Solution:** Simple text file logging with structured format
**Rationale:** Plain text format is universally readable and doesn't require database setup

The `save_entry()` function stores:
- SSID (network name)
- WPS PIN
- Pre-shared key (password)
- Timestamp of successful attack
- Tool attribution

Data stored in: `store/FARHAN-Shot_crack_data.txt`

## Network Manager Integration

Use `-s` / `--save` to have successful credentials automatically added to:
- `nmcli` on Linux
- Android WiFi settings (via Companion class `__add_network_to_manager`)

## Router Vulnerability Database

**Problem:** Need to identify which routers are susceptible to WPS attacks
**Solution:** Text-based database of vulnerable router models with version information
**Rationale:** Flat file approach allows easy updates and minimal overhead

Database contains 647 entries including:
- Router manufacturer and model
- Hardware/firmware version
- Known vulnerabilities (Pixie Dust, NULL PIN)

Vuln check matches against BOTH the `model` field AND the `Device name` field from the iw scan.

## Attack Methodology

**Problem:** Different routers respond differently to WPS attacks
**Solution:** Multi-strategy attack approach with adaptive timeouts
**Rationale:** Increases success rate across diverse router models

Key features:
- Pixie Dust attack optimization
- NULL PIN detection: `single_connection()` checks `if pin is None` (not `if not pin`) so empty string "" is valid
- `smart_bruteforce()` probes NULL PIN (empty `''`) first before half-by-half loop
- Adaptive timeout for long-distance attacks
- Enhanced error handling for various attack scenarios

## WPS PIN Algorithms

All algorithms are methods of the `WPSpin` class inside `main.py`:

Standard (from OneShot / 3WiFi):
- `pinJSR`, `pinDSL`, `pinCisco`, `pinBrcm1`–`pinBrcm3`, `pinAirocon`
- `pinEmpty` — NULL PIN; OUI list expanded to 30+ prefixes

New vendor algorithms (added from OneShot-Extended integration):
- `pinZTE` — XOR of last 4 MAC bytes with 0x55AA55AA
- `pinHuawei` — nibble-XOR accumulation (HG series routers)
- `pinSercomm` — rotated NIC bytes × prime 17
- `pinRalink` — symmetric byte-pair XOR (MediaTek / Ralink chips)
- `pinTPLinkMac` — weighted positional byte sum

Each new algorithm has OUI prefix entries in `_suggest()`.

## Scanner Enhancements

`WiFiScanner.iw_scanner()`:
- Parses `WPS version` field from iw scan output
- WPS 1.0 networks highlighted in `dark_green` in the table
- WPA3/SAE security type detection
- Vuln DB check on both model string and device name
- `Ver.` column in network table

`WiFiScanner.prompt_network(clear=True)`:
- Refactored from recursion to a proper `while` loop
- `clear` parameter controlled by `-c` / `--clear` CLI flag
- Returns `None` on exit (0 or user choice), avoids stack overflow on large scan sessions

## CLI Arguments

All arguments in `main.py` `argparse` block:

| Flag | Description |
|------|-------------|
| `-i` / `--interface` | WiFi interface |
| `-b` / `--bssid` | Target BSSID |
| `-p` / `--pin` | Specific PIN (use `""` for NULL PIN) |
| `-K` / `--pixie-dust` | Pixie Dust attack |
| `-B` / `--bruteforce` | Smart bruteforce |
| `-d` / `--delay` | Delay between attempts |
| `-w` / `--write` | Write credentials to file |
| `-s` / `--save` | Save to network manager |
| `-c` / `--clear` | Clear screen before each scan |
| `--dts` | Do NOT toggle Android WiFi |
| `-F` / `--pixie-force` | Pixiewps --force |
| `-X` / `--show-pixie-cmd` | Always print pixiewps command |
| `--vuln-list` | Custom vuln DB file |
| `--iface-down` | Bring interface down when done |
| `-l` / `--loop` | Loop mode |
| `-r` / `--reverse-scan` | Reverse network list |
| `--mtk-wifi` | MediaTek SoC WiFi driver toggle |
| `-v` / `--verbose` | Verbose output |
| `--push-button-connect` | WPS PBC mode |

## Python Version Requirement

Requires Python **3.9+** (hex check: `0x03090F0`).

## Cross-Platform Compatibility

- `os.name` detection for clear screen commands
- `pathlib.Path` for cross-platform file handling
- Standard Python libraries for maximum compatibility

# External Dependencies

## Core Python Libraries

- `subprocess` — external command execution
- `tempfile` — temporary file management during attacks
- `socket` — network interface operations
- `pathlib` — cross-platform file path handling
- `datetime` — timestamp generation for logs
- `collections` & `statistics` — attack optimization
- `csv` — structured data export

## System Requirements

**External Tools:**
- wpa_supplicant — WPS authentication engine
- pixiewps — Pixie Dust offline attack tool
- iw — WiFi scanning
- rfkill — RF-Kill management (auto-invoked on startup)
- nmcli (optional) — Linux network manager for credential saving

**Platform Compatibility:**
- Linux (primary platform)
- Android via Termux (with root)
- Replit cloud environment (demo mode via `demo.py`)

## File System Dependencies

- Write access to `store/` directory for credential logging
- Read access to `vulnwsc.txt` for vulnerability database
- Read access to `pins.csv` for MAC→PIN lookup
- Temporary file creation permissions for attack operations
