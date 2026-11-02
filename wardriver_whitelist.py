#!/usr/bin/env python3
"""
wardriver_whitelist.py — protected-device whitelist for warboy-wardriver.

Friendly-fire protection for an AUTHORIZED engagement: the client provides the
list of their own/known devices (APs, SSIDs, client MACs) that must NOT be
disturbed. The wardriver assesses everything else in the authorized area to
surface unauthorized / rogue devices, while these whitelisted devices are
always skipped.

Loaded from a local JSON file (default ./wardriver_whitelist.json, or
$WARDRIVER_WHITELIST). FAIL-SAFE: no file, empty list, or stale cache = treat
everything as protected = no offensive action at all.
"""

import json
import os
import time
from pathlib import Path
from typing import Optional, Set, List, Dict, Any
from datetime import datetime, timezone, timedelta

CACHE_PATHS = [
    Path(os.environ.get("WARDRIVER_WHITELIST", "wardriver_whitelist.json")),
]

AUDIT_LOG = Path(os.environ.get("WARDRIVER_WHITELIST_LOG", "wardriver_whitelist.log"))
REFRESH_INTERVAL_SEC = 3600
MAX_STALE_HOURS = 24


# =============================================================================
# WHITELIST ENFORCEMENT CLASS
# =============================================================================

class WardriverWhitelist:
    """
    Friendly-fire protection for Wardriver. Fail-safe by design.

    Check order (short-circuit on first match):
      1. BSSID exact match (target AP is own router)
      2. BSSID OUI prefix match (future-proof vendor families)
      3. SSID exact match (case-sensitive)
      4. SSID prefix (startswith) match
      5. Client MAC match (NoV node protection for per-client deauths)
    """

    def __init__(self, endpoint_id: str = 'unknown',
                 force_cache_path: Optional[Path] = None):
        self.endpoint_id = endpoint_id
        self.loaded = False
        self.load_source: Optional[str] = None
        self.load_error: Optional[str] = None
        self.cache_path: Optional[Path] = None
        self.last_refresh: Optional[datetime] = None
        self.cache_timestamp: Optional[datetime] = None

        self.ssid_exact: Set[str] = set()
        self.ssid_prefix: List[str] = []
        self.bssid_exact: Set[str] = set()
        self.bssid_oui: Set[str] = set()
        self.client_macs: Set[str] = set()

        self.checks_total = 0
        self.hits_total = 0
        self.hits_by_rule: Dict[str, int] = {
            'bssid_exact': 0,
            'bssid_oui': 0,
            'ssid_exact': 0,
            'ssid_prefix': 0,
            'client_mac': 0,
            'fail_safe': 0,
        }

        if force_cache_path:
            self.cache_path = force_cache_path
        else:
            self._select_cache_path()

        self._load_from_cache()

    # =========================================================================
    # CACHE MANAGEMENT
    # =========================================================================

    def _select_cache_path(self):
        for p in CACHE_PATHS:
            if p.exists():
                self.cache_path = p
                return
        for p in CACHE_PATHS:
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                self.cache_path = p
                return
            except (PermissionError, OSError):
                continue
        self.cache_path = None

    def _load_from_cache(self):
        if not self.cache_path or not self.cache_path.exists():
            self._audit('NO_CACHE', f'endpoint={self.endpoint_id} cache_path={self.cache_path}')
            return

        try:
            with open(self.cache_path) as f:
                data = json.load(f)
            self._apply_rules(data)
            self.load_source = f'cache:{self.cache_path}'
            self.loaded = True
            self.cache_timestamp = self._parse_timestamp(data.get('_updated'))
            self._audit(
                'LOADED_CACHE',
                f'endpoint={self.endpoint_id} path={self.cache_path} '
                f'ssid={len(self.ssid_exact)} bssid={len(self.bssid_exact)} '
                f'client_macs={len(self.client_macs)} '
                f'cache_age_hours={self._cache_age_hours():.1f}'
            )
        except Exception as e:
            self.load_error = f'cache load failed: {e}'
            self._audit('LOAD_ERROR', f'endpoint={self.endpoint_id} error={e}')

    def _apply_rules(self, data: Dict[str, Any]):
        self.ssid_exact = set(data.get('ssid_whitelist', {}).get('entries', []))
        self.ssid_prefix = list(data.get('ssid_pattern_whitelist', {}).get('entries', []))
        self.bssid_exact = set(b.upper() for b in data.get('bssid_whitelist', {}).get('entries', []))
        self.bssid_oui = set(o.upper() for o in data.get('bssid_oui_whitelist', {}).get('entries', []))
        self.client_macs = set(m.upper() for m in data.get('client_macs', {}).get('entries', []))

    @staticmethod
    def _parse_timestamp(ts: Optional[str]) -> Optional[datetime]:
        if not ts:
            return None
        try:
            if ts.endswith('Z'):
                ts = ts[:-1] + '+00:00'
            # Handle date-only format like "2026-04-18"
            if len(ts) == 10 and ts[4] == '-' and ts[7] == '-':
                ts = ts + 'T00:00:00+00:00'
            dt = datetime.fromisoformat(ts)
            # Force UTC if naive
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            return None

    def _cache_age_hours(self) -> float:
        if not self.cache_timestamp:
            return 999.0
        delta = datetime.now(timezone.utc) - self.cache_timestamp
        return delta.total_seconds() / 3600.0

    # =========================================================================
    # WHITELIST (RE)LOAD
    # =========================================================================

    def refresh(self, force: bool = False) -> bool:
        """Public release: whitelist is local-only. Re-read the file."""
        self._load_from_cache()
        return self.loaded

    # =========================================================================
    # PROTECTION CHECK (called by wardriver.py before every deauth)
    # =========================================================================

    def is_protected(self,
                     bssid: Optional[str] = None,
                     ssid: Optional[str] = None,
                     client_mac: Optional[str] = None) -> bool:
        """
        Return True if target is FRIENDLY and must not be attacked.
        Return False ONLY if all checks pass AND whitelist properly loaded.

        Fail-safe: unloaded/empty/stale whitelist = True (no attacks).
        """
        self.checks_total += 1

        if not self.loaded:
            self.hits_by_rule['fail_safe'] += 1
            self.hits_total += 1
            return True

        total_rules = (
            len(self.ssid_exact) + len(self.ssid_prefix)
            + len(self.bssid_exact) + len(self.bssid_oui)
            + len(self.client_macs)
        )
        if total_rules == 0:
            self.hits_by_rule['fail_safe'] += 1
            self.hits_total += 1
            return True

        if self._cache_age_hours() > MAX_STALE_HOURS:
            self.hits_by_rule['fail_safe'] += 1
            self.hits_total += 1
            return True

        if bssid:
            bssid_upper = bssid.upper()
            if bssid_upper in self.bssid_exact:
                self.hits_by_rule['bssid_exact'] += 1
                self.hits_total += 1
                return True
            oui = ':'.join(bssid_upper.split(':')[:3])
            if oui in self.bssid_oui:
                self.hits_by_rule['bssid_oui'] += 1
                self.hits_total += 1
                return True

        if ssid:
            if ssid in self.ssid_exact:
                self.hits_by_rule['ssid_exact'] += 1
                self.hits_total += 1
                return True
            for prefix in self.ssid_prefix:
                if ssid.startswith(prefix):
                    self.hits_by_rule['ssid_prefix'] += 1
                    self.hits_total += 1
                    return True

        if client_mac:
            client_upper = client_mac.upper()
            if client_upper in self.client_macs:
                self.hits_by_rule['client_mac'] += 1
                self.hits_total += 1
                return True

        return False

    def get_stats(self) -> Dict[str, Any]:
        return {
            'loaded': self.loaded,
            'load_source': self.load_source,
            'load_error': self.load_error,
            'cache_path': str(self.cache_path) if self.cache_path else None,
            'cache_age_hours': self._cache_age_hours(),
            'last_refresh': self.last_refresh.isoformat() if self.last_refresh else None,
            'checks_total': self.checks_total,
            'hits_total': self.hits_total,
            'hits_by_rule': dict(self.hits_by_rule),
            'rule_counts': {
                'ssid_exact': len(self.ssid_exact),
                'ssid_prefix': len(self.ssid_prefix),
                'bssid_exact': len(self.bssid_exact),
                'bssid_oui': len(self.bssid_oui),
                'client_macs': len(self.client_macs),
            },
        }

    # =========================================================================
    # AUDIT LOG
    # =========================================================================

    def _audit(self, event: str, detail: str):
        try:
            AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).isoformat()
            with open(AUDIT_LOG, 'a') as f:
                f.write(f"[{ts}] [{event}] {detail}\n")
        except Exception:
            pass


# =============================================================================
# CLI / SELF-TEST
# =============================================================================

if __name__ == '__main__':
    import sys
    print("=== WARDRIVER WHITELIST SELF-TEST ===\n")
    wl = WardriverWhitelist(endpoint_id='selftest')
    print(f"Loaded:       {wl.loaded}")
    print(f"Source:       {wl.load_source}")
    print(f"Cache path:   {wl.cache_path}")
    print(f"Cache age:    {wl._cache_age_hours():.2f} hours")
    print(f"Load error:   {wl.load_error}")
    print()

    stats = wl.get_stats()
    print("Rule counts:")
    for k, v in stats['rule_counts'].items():
        print(f"  {k}: {v}")
    print()

    print("Refresh from local whitelist...")
    ok = wl.refresh(force=True)
    print(f"  Result: {'OK' if ok else 'FAILED (cache still in effect)'}")
    print()

    test_targets = [
        ('DC:39:6F:AF:8A:8E', 'FRITZ!Box 6660 Cable DZ', None, 'FRIENDLY_ROUTER'),
        ('AA:BB:CC:DD:EE:FF', 'RandomNeighbor', None, 'HOSTILE'),
        ('12:34:56:78:9A:BC', 'CUPRA-Test-Target', None, 'HOSTILE_CAR'),
        (None, None, '08:36:C9:7D:40:0A', 'CLIENT_MAC_CLIENT'),
    ]
    print("Protection checks:")
    for bssid, ssid, client, label in test_targets:
        result = wl.is_protected(bssid=bssid, ssid=ssid, client_mac=client)
        verdict = 'PROTECTED' if result else 'ATTACK_ALLOWED'
        print(f"  [{label:25}] bssid={bssid} ssid={ssid} client={client} -> {verdict}")
    print()

    print("Final stats:")
    stats = wl.get_stats()
    print(f"  checks_total: {stats['checks_total']}")
    print(f"  hits_total:   {stats['hits_total']}")
    for k, v in stats['hits_by_rule'].items():
        if v > 0:
            print(f"  hit[{k}]: {v}")
