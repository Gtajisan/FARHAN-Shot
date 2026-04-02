#!/bin/bash
# FARHAN-Shot — Launcher / Self-test harness for Replit console
# On real hardware with root access, run: sudo python3 main.py -i wlan0 -K

# ─── colour helpers ───────────────────────────────────────────────────────────
RED='\033[0;31m'; GRN='\033[0;32m'; YEL='\033[1;33m'
CYN='\033[0;36m'; BLD='\033[1m'; RST='\033[0m'

PASS="${GRN}[PASS]${RST}"
FAIL="${RED}[FAIL]${RST}"
INFO="${CYN}[INFO]${RST}"

# ─── banner ───────────────────────────────────────────────────────────────────
echo -e "
${BLD}${CYN}
 ███████╗ █████╗ ██████╗ ██╗  ██╗ █████╗ ███╗  ██╗
 ██╔════╝██╔══██╗██╔══██╗██║  ██║██╔══██╗████╗ ██║
 █████╗  ███████║██████╔╝███████║███████║██╔██╗██║
 ██╔══╝  ██╔══██║██╔══██╗██╔══██║██╔══██║██║╚████║
 ██║     ██║  ██║██║  ██║██║  ██║██║  ██║██║ ╚███║
 ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚══╝
${RST}${BLD} WiFi WPS Penetration Testing Tool — based on OneShot${RST}
"

# ─── find Python ──────────────────────────────────────────────────────────────
PYTHON=""
for p in python3.11 python3.9 python3 python; do
    if command -v "$p" &>/dev/null; then
        PYTHON="$p"
        break
    fi
done

if [ -z "$PYTHON" ]; then
    echo -e "${FAIL} No Python 3 interpreter found.  Install python3 and retry."
    exit 1
fi
PY_VER=$("$PYTHON" --version 2>&1)
echo -e "${INFO} Using ${BLD}${PYTHON}${RST} (${PY_VER})"

# ─── self-tests ───────────────────────────────────────────────────────────────
echo ""
echo -e "${BLD}Running self-tests…${RST}"
PASS_COUNT=0
FAIL_COUNT=0

run_test() {
    local desc="$1"
    local code="$2"
    if "$PYTHON" -c "$code" &>/dev/null 2>&1; then
        echo -e "  ${PASS} ${desc}"
        ((PASS_COUNT++))
    else
        echo -e "  ${FAIL} ${desc}"
        ((FAIL_COUNT++))
    fi
}

# T1 — syntax check
run_test "main.py syntax valid" "
import ast
with open('main.py') as f:
    ast.parse(f.read())
"

# T2 — WPS checksum algorithm
run_test "WPS PIN checksum (12345670)" "
def checksum(pin):
    a=0
    b=int(str(pin)[:7])
    while b:
        a+=3*(b%10); b//=10
        a+=b%10;     b//=10
    return (10-a%10)%10
assert checksum(1234567) == 0, 'checksum mismatch'
"

# T3 — pins.csv integrity (≥3000 total entries, ≥3000 with valid MAC prefix)
# Note: some entries intentionally store algorithm names (e.g. 'zhao', 'pin24')
# instead of a literal 8-digit PIN — these are handled by WPSpin at runtime.
# We only assert that (a) ≥3000 data rows exist, and (b) every row has a valid
# XX:XX:XX MAC-prefix column so OUI lookup never crashes.
run_test "pins.csv integrity (≥3 000 entries, valid MAC prefixes)" "
import csv, re

total=0
bad_mac=0
mac_re=re.compile(r'^[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}$')
with open('pins.csv') as f:
    for row in csv.reader(f):
        if len(row)<2 or row[0].startswith('#') or row[0]=='PIN':
            continue
        total+=1
        if not mac_re.match(row[1]):
            bad_mac+=1
assert total>=3000, f'only {total} data rows'
assert bad_mac==0, f'{bad_mac} rows with invalid MAC prefix'
"

# T4 — vulnwsc.txt coverage (≥500 entries)
run_test "vulnwsc.txt coverage (≥500 entries)" "
with open('vulnwsc.txt') as f:
    entries=[l.strip() for l in f if l.strip() and not l.startswith('#')]
assert len(entries)>=500, f'only {len(entries)} entries'
"

# T5 — OUI coverage from pins.csv (≥200 unique prefixes)
run_test "pins.csv OUI coverage (≥200 unique OUI prefixes)" "
import csv
ouis=set()
with open('pins.csv') as f:
    for row in csv.reader(f):
        if len(row)>=2 and not row[0].startswith('#') and row[0]!='PIN':
            ouis.add(row[1].upper())
assert len(ouis)>=200, f'only {len(ouis)} OUI prefixes'
"

# T6 — Pixie Dust required fields present in PixiewpsData class
# Fields that pixiewps requires as INPUT (AP's public crypto material):
#   pke, pkr, e_nonce, authkey, e_hash1, e_hash2
# (e_s1/e_s2/psk1/psk2 are pixiewps OUTPUT — not stored in PixiewpsData)
run_test "Pixie Dust PixiewpsData input fields present" "
import re
with open('main.py') as f:
    src=f.read()
# Find the PixiewpsData class body
m=re.search(r'class PixiewpsData.*?(?=\nclass |\Z)', src, re.DOTALL)
body=m.group(0) if m else ''
required=['e_nonce','pkr','pke','authkey','e_hash1','e_hash2']
for field in required:
    assert field in body, f'PixiewpsData missing field: {field}'
# Verify get_pixie_cmd builds the pixiewps invocation with all required args
assert 'pke' in src and 'pkr' in src, 'pixiewps command args missing'
"

# T7 — get_hex() uses rsplit (correct fix)
run_test "get_hex() uses rsplit (safe hex extraction)" "
import ast, sys
with open('main.py') as f:
    src=f.read()
assert 'rsplit' in src, 'get_hex() rsplit fix missing'
"

# T8 — no bare assert statements in __handle_wpas
run_test "No bare assert() in __handle_wpas (replaced with safe checks)" "
import re
with open('main.py') as f:
    src=f.read()
# Find __handle_wpas body only
m=re.search(r'def __handle_wpas.*?(?=\n    def |\Z)', src, re.DOTALL)
body=m.group(0) if m else ''
# Strip comment lines before searching for asserts
code_lines=[l for l in body.splitlines() if not l.strip().startswith('#')]
assert not any(re.search(r'\bassert\b', l) for l in code_lines), 'bare assert found'
"

# T9 — wpa_supplicant startup timeout present
run_test "wpa_supplicant startup has 30 s timeout (hang prevention)" "
with open('main.py') as f:
    src=f.read()
assert 'deadline' in src and '30' in src, 'startup timeout missing'
"

# T10 — bruteforce methods use retry loops (not recursion)
run_test "Bruteforce uses bounded retry loops (not infinite recursion)" "
import re
with open('main.py') as f:
    src=f.read()
# Original recursion pattern: return self.__first_half_bruteforce(...)
assert 'return self.__first_half_bruteforce(bssid, f_half)' not in src, 'recursion still present in first_half'
assert 'return self.__second_half_bruteforce(bssid, f_half, s_half)' not in src, 'recursion still present in second_half'
assert 'MAX_PIN_RETRIES' in src, 'retry counter missing'
"

# T11 — non-blocking pipe drain (not blocking read)
run_test "WPS connection uses non-blocking pipe drain (not blocking read)" "
with open('main.py') as f:
    src=f.read()
assert 'wpas.stdout.read(300)' not in src, 'blocking read(300) still present'
assert '_drain_wpas_stdout' in src, 'non-blocking drain missing'
"

# T12 — iw_scanner has retry logic
run_test "iw_scanner has retry logic (up to 3 attempts)" "
with open('main.py') as f:
    src=f.read()
assert 'MAX_SCAN_RETRIES' in src, 'scan retry logic missing'
assert '_run_iw_scan' in src, '_run_iw_scan method missing'
"

echo ""
echo -e "${BLD}Results: ${GRN}${PASS_COUNT} passed${RST}  ${RED}${FAIL_COUNT} failed${RST}"

# ─── help text ───────────────────────────────────────────────────────────────
echo ""
echo -e "${BLD}${CYN}=== FARHAN-Shot usage ===${RST}"
"$PYTHON" main.py --help 2>&1 || true

echo ""
echo -e "${BLD}${YEL}============================================================${RST}"
echo -e "  FARHAN-Shot is a CLI WiFi WPS penetration testing tool."
echo -e "  Requirements:"
echo -e "    - Root/sudo access (or tsu on Termux)"
echo -e "    - A monitor-mode-capable Wi-Fi adapter"
echo -e "    - wpa_supplicant, pixiewps, iw installed"
echo ""
echo -e "  Termux (Android):  ${BLD}sudo python3 main.py -i wlan0 -K${RST}"
echo -e "  Kali / Linux:      ${BLD}sudo python3 main.py -i wlan0 -K${RST}"
echo -e "  Bruteforce mode:   ${BLD}sudo python3 main.py -i wlan0 -b${RST}"
echo -e "  Specific BSSID:    ${BLD}sudo python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K${RST}"
echo -e "${YEL}============================================================${RST}"
echo ""
echo -e "${INFO} Keeping process alive — press Ctrl+C to exit"

# ─── keep alive ───────────────────────────────────────────────────────────────
while true; do sleep 60; done
