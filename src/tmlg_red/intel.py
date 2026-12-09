"""Enrich / R.E.D Intel: CISA KEV, FIRST EPSS, IP feeds, and DNS ownership checks."""
from __future__ import annotations

import ipaddress
import json
import time
import urllib.parse
from pathlib import Path

from .audit import AuditLog
from .net import intel_get

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
DOH_URL = "https://dns.google/resolve?type=TXT&name="

# Minimal offline snapshot for the CVEs R.E.D fingerprints, used only when the
# live KEV feed cannot be reached. Source: CISA KEV catalog.
KEV_SNAPSHOT = {
    "CVE-2021-41773": {"vendorProject": "Apache", "product": "HTTP Server", "dateAdded": "2021-11-03",
                       "vulnerabilityName": "Apache HTTP Server Path Traversal Vulnerability"},
    "CVE-2021-42013": {"vendorProject": "Apache", "product": "HTTP Server", "dateAdded": "2021-11-03",
                       "vulnerabilityName": "Apache HTTP Server Path Traversal Vulnerability"},
    "CVE-2024-3400": {"vendorProject": "Palo Alto Networks", "product": "PAN-OS", "dateAdded": "2024-04-12",
                      "vulnerabilityName": "Palo Alto Networks PAN-OS Command Injection Vulnerability"},
    "CVE-2023-46805": {"vendorProject": "Ivanti", "product": "Connect Secure", "dateAdded": "2024-01-10",
                       "vulnerabilityName": "Ivanti Connect Secure and Policy Secure Authentication Bypass"},
    "CVE-2024-21887": {"vendorProject": "Ivanti", "product": "Connect Secure", "dateAdded": "2024-01-10",
                       "vulnerabilityName": "Ivanti Connect Secure and Policy Secure Command Injection"},
    "CVE-2018-13379": {"vendorProject": "Fortinet", "product": "FortiOS", "dateAdded": "2021-11-03",
                       "vulnerabilityName": "Fortinet FortiOS SSL VPN Path Traversal Vulnerability"},
}


class Intel:
    def __init__(self, cache_dir: Path, audit: AuditLog | None = None, run_id: str | None = None,
                 offline: bool = False):
        self.cache_dir = cache_dir
        self.audit = audit
        self.run_id = run_id
        self.offline = offline
        self._kev: dict | None = None
        self.kev_source = "none"

    # ---- KEV ------------------------------------------------------------------
    def kev(self, refresh: bool = False) -> dict:
        if self._kev is not None and not refresh:
            return self._kev
        cache = self.cache_dir / "kev.json"
        fresh = cache.exists() and time.time() - cache.stat().st_mtime < 86400
        if cache.exists() and (fresh or self.offline) and not refresh:
            self._kev, self.kev_source = json.loads(cache.read_text()), "cache"
            return self._kev
        if not self.offline:
            try:
                data = intel_get(KEV_URL, self.audit, run_id=self.run_id, timeout=30)
                self._kev = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
                cache.write_text(json.dumps(self._kev))
                self.kev_source = "live"
                return self._kev
            except Exception:
                pass
        self._kev, self.kev_source = dict(KEV_SNAPSHOT), "bundled snapshot"
        return self._kev

    # ---- EPSS -----------------------------------------------------------------
    def epss(self, cves: list[str]) -> dict[str, float]:
        if self.offline or not cves:
            return {}
        try:
            data = intel_get(EPSS_URL + urllib.parse.quote(",".join(sorted(set(cves)))), self.audit,
                             run_id=self.run_id)
            return {row["cve"]: float(row["epss"]) for row in data.get("data", [])}
        except Exception:
            return {}

    # ---- IP feeds ---------------------------------------------------------------
    def ip_feed(self, sources: list[str]) -> dict[str, str]:
        """Load plain-text IP/CIDR lists (one per line). Returns {network: source}."""
        nets = {}
        for src in sources:
            try:
                if src.startswith(("http://", "https://")):
                    if self.offline:
                        continue
                    import urllib.request
                    with urllib.request.urlopen(src, timeout=20) as r:
                        text = r.read().decode("utf-8", "replace")
                    if self.audit:
                        self.audit.write("intel", run=self.run_id, method="GET", url=src, status=200)
                else:
                    text = Path(src.removeprefix("file://")).expanduser().read_text()
            except Exception:
                continue
            for line in text.splitlines():
                line = line.split("#")[0].strip().split()[0] if line.split("#")[0].strip() else ""
                if not line:
                    continue
                try:
                    nets[str(ipaddress.ip_network(line, strict=False))] = src
                except ValueError:
                    pass
        return nets


def ip_hits(ip: str, nets: dict[str, str]) -> list[str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return []
    return [src for n, src in nets.items() if addr in ipaddress.ip_network(n)]


def dns_txt(name: str, audit: AuditLog | None = None) -> list[str]:
    data = intel_get(DOH_URL + urllib.parse.quote(name), audit, headers={"Accept": "application/dns-json"})
    return [a.get("data", "").strip('"') for a in data.get("Answer", []) or [] if a.get("type") == 16]
