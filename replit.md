# Overview

FARHAN-Shot is a WiFi security assessment tool built on top of the OneShot WPS PIN attack framework. This Python-based application is designed for ethical security testing of WiFi networks with WPS (WiFi Protected Setup) enabled. The tool focuses on identifying vulnerable routers and attempting to retrieve WiFi credentials through WPS PIN attacks, including Pixie Dust attacks. It features an enhanced user interface with color-coded terminal output, a database of 300+ vulnerable router models, and adaptive attack mechanisms for improved success rates.

# User Preferences

Preferred communication style: Simple, everyday language.

# System Architecture

## Application Structure

**Problem:** Need a lightweight, terminal-based security assessment tool that can run in constrained environments
**Solution:** Single-script Python application with modular color support
**Rationale:** Simple file structure makes the tool portable and easy to deploy on various systems including Replit

The application follows a flat file structure:
- `main.py` - Core application logic and attack orchestration
- `demo.py` - Demonstration mode with branded banner display
- `colors.py` - ANSI color codes library for terminal styling
- `vulnwsc.txt` / `vulnwsc_original.txt` - Database of vulnerable router models

## Terminal Interface Design

**Problem:** Need clear visual feedback during security testing operations
**Solution:** ANSI color-coded output system with predefined status indicators
**Rationale:** Color coding improves readability and helps users quickly identify success, errors, and warnings

Status indicators implemented:
- `ok` (green) - Successful operations
- `err` (red) - Errors and failures
- `ask` (cyan) - User input prompts
- `info` (blue) - Informational messages
- `warn` (yellow) - Warnings
- `p_status` (green) - Progress indicators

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

## Router Vulnerability Database

**Problem:** Need to identify which routers are susceptible to WPS attacks
**Solution:** Text-based database of vulnerable router models with version information
**Rationale:** Flat file approach allows easy updates and minimal overhead

Database contains 300+ entries including:
- Router manufacturer and model
- Hardware/firmware version
- Known vulnerabilities (Pixie Dust, NULL PIN)

## Attack Methodology

**Problem:** Different routers respond differently to WPS attacks
**Solution:** Multi-strategy attack approach with adaptive timeouts
**Rationale:** Increases success rate across diverse router models

Key features:
- Pixie Dust attack optimization
- NULL PIN detection and handling
- Adaptive timeout for long-distance attacks
- Enhanced error handling for various attack scenarios

## Cross-Platform Compatibility

**Problem:** Tool needs to work on different operating systems
**Solution:** Platform-agnostic screen clearing and file path handling
**Rationale:** Ensures consistent behavior across Windows, Linux, and cloud environments

Implementation:
- `os.name` detection for appropriate clear screen commands
- `pathlib.Path` for cross-platform file handling
- Standard Python libraries for maximum compatibility

# External Dependencies

## Core Python Libraries

The application relies on Python standard library modules:
- `subprocess` - For executing external commands and tools
- `tempfile` - Temporary file management during attacks
- `socket` - Network interface operations
- `pathlib` - Cross-platform file path handling
- `datetime` - Timestamp generation for logs
- `collections` & `statistics` - Data analysis for attack optimization
- `csv` - Structured data export capabilities

## System Requirements

**External Tools:**
- OneShot 0.0.2 framework (rofl0r) - Core WPS attack engine
- WiFi interface with monitor mode support
- Root/administrator privileges for network interface manipulation

**Platform Compatibility:**
- Linux (primary platform)
- Replit cloud environment (demo mode)
- Windows (limited support via command adaptations)

## File System Dependencies

**Storage Requirements:**
- Write access to `store/` directory for credential logging
- Read access to `vulnwsc.txt` for vulnerability database
- Temporary file creation permissions for attack operations

## Network Dependencies

**Requirements:**
- WiFi adapter with monitor mode capability
- WPS-enabled target networks within range
- No internet connectivity required for core functionality (offline capable)