#!/usr/bin/env python3
"""
PMKID Extraction Module for Wardriver
Parses PMKID from EAPOL-Key Message 1 frames.

PMKID Location:
  EAPOL-Key Frame
    └── Key Data (variable length)
         └── RSN PMKID KDE
              ├── Type: 0xDD (vendor-specific)
              ├── Length: 22 (4 OUI + 1 type + 1 reserved + 16 PMKID)
              ├── OUI: 00:0F:AC
              ├── Data Type: 0x04 (PMKID)
              └── PMKID: 16 bytes
"""

from typing import Optional, Tuple
import struct

# Scapy imports - handle gracefully if not available
try:
    from scapy.all import EAPOL, Dot11
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def is_eapol_message_1(pkt) -> bool:
    """
    Check if packet is EAPOL-Key Message 1 (AP → Client).
    Message 1 has:
      - Key Info: Pairwise=1, Install=0, KeyAck=1, KeyMIC=0
      - Contains ANonce but no SNonce
    """
    # Handle None input
    if pkt is None:
        return False
    
    if not SCAPY_AVAILABLE:
        return False
    
    try:
        if not pkt.haslayer(EAPOL):
            return False
        
        raw = bytes(pkt[EAPOL])
        if len(raw) < 99:
            return False
        
        # EAPOL-Key starts after 4-byte EAPOL header
        # Key Info at offset 5-6 (2 bytes, big-endian)
        key_info = struct.unpack('>H', raw[5:7])[0]
        
        # Message 1 flags:
        # - Bit 3 (0x0008): Pairwise = 1
        # - Bit 6 (0x0040): Install = 0
        # - Bit 7 (0x0080): KeyAck = 1
        # - Bit 8 (0x0100): KeyMIC = 0
        pairwise = (key_info & 0x0008) != 0
        install = (key_info & 0x0040) != 0
        key_ack = (key_info & 0x0080) != 0
        key_mic = (key_info & 0x0100) != 0
        
        return pairwise and not install and key_ack and not key_mic
    except:
        return False


def extract_pmkid(pkt) -> Optional[Tuple[str, str, str, str]]:
    """
    Extract PMKID from EAPOL-Key Message 1.
    
    Returns:
        Tuple of (pmkid_hex, ap_mac, client_mac, ssid) or None
    """
    # Handle None input
    if pkt is None:
        return None
    
    if not SCAPY_AVAILABLE:
        return None
    
    if not is_eapol_message_1(pkt):
        return None
    
    try:
        raw = bytes(pkt[EAPOL])
        
        # Key Data Length at offset 97-98
        key_data_len = struct.unpack('>H', raw[97:99])[0]
        if key_data_len == 0:
            return None
        
        key_data = raw[99:99 + key_data_len]
        
        # Parse KDEs in Key Data
        i = 0
        pmkid = None
        while i < len(key_data) - 6:
            kde_type = key_data[i]
            kde_len = key_data[i + 1]
            
            if kde_type == 0xDD and kde_len >= 20:
                oui = key_data[i + 2:i + 5]
                data_type = key_data[i + 5]
                
                # PMKID KDE: OUI 00:0F:AC, Type 0x04
                if oui == b'\x00\x0f\xac' and data_type == 0x04:
                    pmkid = key_data[i + 6:i + 6 + 16].hex()
                    break
            
            i += 2 + kde_len
        
        if not pmkid:
            return None
        
        # Extract MAC addresses from Dot11 layer
        if not pkt.haslayer(Dot11):
            return None
        
        dot11 = pkt[Dot11]
        
        # For EAPOL from AP to Client:
        # addr1 = Client (destination)
        # addr2 = AP (source)
        # addr3 = BSSID (usually same as addr2)
        client_mac = dot11.addr1.replace(':', '').upper()
        ap_mac = dot11.addr2.replace(':', '').upper()
        
        # SSID not in EAPOL - must be looked up from beacon cache
        ssid = ""
        
        return (pmkid, ap_mac, client_mac, ssid)
    
    except Exception as e:
        return None


def pmkid_to_hashcat(pmkid: str, ap_mac: str, client_mac: str, ssid: str) -> str:
    """
    Format PMKID for hashcat mode 22000.
    
    Format: WPA*01*PMKID*AP_MAC*CLIENT_MAC*ESSID_HEX
    """
    essid_hex = ssid.encode('utf-8').hex() if ssid else ""
    return f"WPA*01*{pmkid}*{ap_mac}*{client_mac}*{essid_hex}"


def save_pmkid(filepath: str, pmkid: str, ap_mac: str, client_mac: str, ssid: str):
    """Save PMKID in hashcat 22000 format."""
    line = pmkid_to_hashcat(pmkid, ap_mac, client_mac, ssid)
    with open(filepath, 'a') as f:
        f.write(line + '\n')
