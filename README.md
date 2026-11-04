<p align="center"><img src="banner.jpg" alt="WARDRIVER — Network of Valhalla" width="100%"></p>

# warboy-wardriver

A full-Linux, Scapy-based **WiFi rogue-device assessment & handshake-capture**
tool for **authorized** wireless engagements. Built by **Warboy**.

In a defined, in-scope area it channel-hops 2.4 + 5 GHz, maps every access point
and client it sees, flags devices that **aren't on the client's whitelist** as
potential rogue/unauthorized devices, and captures WPA handshakes + PMKIDs for
offline analysis (e.g. [hashcat](https://hashcat.net)).

## ⚠️ Authorization is mandatory — read this first

Run this **only** where you're authorized to assess the WiFi in the area: your
own lab, or a client engagement with **written permission** covering the
environment. Deauthenticating or capturing handshakes from networks you don't
own or aren't authorized to test is **illegal in most jurisdictions**. You are
solely responsible for lawful use.

## Friendly-fire protection (whitelist)

The **client provides a whitelist of their own/known devices** — the APs,
SSIDs, and client MACs that must never be disturbed. Those are always skipped;
the tool only assesses the rest of the in-scope area to surface unauthorized
devices.

**Fail-safe:** with **no whitelist file, an empty list, or a stale one**, the
tool treats everything as protected and takes **no offensive action** — it just
maps. You load a real client whitelist to enable an assessment.

```jsonc
// wardriver_whitelist.json  (client-provided known devices to PROTECT)
{
  "ssid_whitelist":        {"entries": ["client-corp-wifi"]},
  "ssid_pattern_whitelist":{"entries": ["client-"]},
  "bssid_whitelist":       {"entries": ["AA:BB:CC:DD:EE:FF"]},
  "bssid_oui_whitelist":   {"entries": ["AA:BB:CC"]},
  "client_macs":           {"entries": ["11:22:33:44:55:66"]}
}
```

## What it does
- Monitor-mode channel hopping (2.4 GHz + 5 GHz)
- Live AP/client mapping (BSSID, SSID, channel, encryption, signal)
- Rogue/unauthorized device surfacing (anything not on the client whitelist)
- WPA 4-way handshake capture → `captures/*.pcap`
- PMKID capture (clientless, from EAPOL M1) → ready for hashcat 22000
- State persistence; graceful monitor-mode restore on exit

## Hardware
Any adapter with **monitor mode + packet injection** (e.g. RTL8812BU/8822BU USB
dongles). Root required (raw 802.11).

## Install & run
```bash
pip install -r requirements.txt
cp wardriver_whitelist.example.json wardriver_whitelist.json   # client's known devices
sudo python3 wardriver.py -i wlan1 -t 600
```

## Just want to map WiFi, never touch it?
See the passive sister project **[wifi-dongle-wardriver](https://github.com/warboy176/wifi-dongle-wardriver)**
— receive-only, WiGLE CSV, zero attack code.

## License
MIT — see [LICENSE](LICENSE). Use responsibly and legally.
