"""Threat-intel lookups (AbuseIPDB for IPs, VirusTotal for hashes/domains) with a disk cache.

Mordor is lab data, so most lookups return nothing interesting; private IPs are never sent.
"""

import ipaddress
import json
import re
import sqlite3
import time
from collections.abc import Callable
from typing import Literal

import httpx

from triage.config import Settings

Kind = Literal["ip", "hash", "domain"]

_HASH = re.compile(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}")
_DOMAIN = re.compile(r"(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")
_INTERNAL_TLDS = (".local", ".lan", ".internal", ".corp", ".home", ".localdomain")


def _valid(indicator: str, kind: Kind) -> bool:
    """The indicator comes from the LLM (steerable by log text), so it must match its kind exactly."""
    if kind == "ip":
        try:
            ipaddress.ip_address(indicator)
        except ValueError:
            return False
        return True
    return bool((_HASH if kind == "hash" else _DOMAIN).fullmatch(indicator))


class ThreatIntel:
    def __init__(self, settings: Settings, client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.s = settings
        self.client = client or httpx.Client(timeout=20)
        self.sleep = sleep
        path = settings.data_dir / "cache" / "intel.sqlite"
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS intel (key TEXT PRIMARY KEY, value TEXT)")

    def lookup(self, indicator: str, kind: Kind) -> dict:
        indicator = indicator.strip()
        if not _valid(indicator, kind):
            return {"status": "invalid", "indicator": indicator[:100], "reason": f"not a valid {kind}"}
        if (kind == "ip" and _is_internal(indicator)) or (
                kind == "domain" and indicator.lower().endswith(_INTERNAL_TLDS)):
            return {"status": "internal", "indicator": indicator}
        key = f"{kind}:{indicator.lower()}"
        row = self.db.execute("SELECT value FROM intel WHERE key = ?", (key,)).fetchone()
        if row:
            return json.loads(row[0])

        result = self._fetch(indicator, kind)
        if result["status"] == "ok":  # only cache real answers
            self.db.execute("INSERT OR REPLACE INTO intel VALUES (?, ?)", (key, json.dumps(result)))
            self.db.commit()
        return result

    def _fetch(self, indicator: str, kind: Kind) -> dict:
        if kind == "ip" and self.s.abuseipdb_api_key:
            resp = self._get("https://api.abuseipdb.com/api/v2/check",
                             headers={"Key": self.s.abuseipdb_api_key, "Accept": "application/json"},
                             params={"ipAddress": indicator, "maxAgeInDays": 90})
            if resp is None:
                return {"status": "error", "indicator": indicator}
            d = resp.json().get("data", {})
            return {"status": "ok", "indicator": indicator, "source": "abuseipdb",
                    "abuse_score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports")}
        if self.s.virustotal_api_key:
            path = {"ip": "ip_addresses", "hash": "files", "domain": "domains"}[kind]
            resp = self._get(f"https://www.virustotal.com/api/v3/{path}/{indicator}",
                             headers={"x-apikey": self.s.virustotal_api_key})
            if resp is None:
                return {"status": "error", "indicator": indicator}
            if resp.status_code == 404:
                return {"status": "ok", "indicator": indicator, "source": "virustotal", "known": False}
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {"status": "ok", "indicator": indicator, "source": "virustotal", "known": True,
                    "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0)}
        return {"status": "unavailable", "indicator": indicator, "reason": "no API key configured"}

    def _get(self, url: str, **kwargs) -> httpx.Response | None:
        """GET with exponential backoff on 429/5xx. None after max_retries failures."""
        for attempt in range(self.s.max_retries):
            try:
                resp = self.client.get(url, **kwargs)
            except httpx.HTTPError:
                resp = None
            if resp is not None and (resp.status_code < 400 or resp.status_code == 404):
                return resp
            if resp is not None and resp.status_code not in (429,) and resp.status_code < 500:
                return None
            self.sleep(2**attempt)
        return None


def _is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
