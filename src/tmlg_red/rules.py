"""Fingerprint rules: product/version detection mapped to CVEs.

`confirmed` means the version string itself is vulnerable. Otherwise the
product is known to have known-exploited CVEs and the finding asks you to
check the version.
"""
from __future__ import annotations

import re

RULES = [
    {"name": "Apache httpd 2.4.49", "where": "server", "pattern": r"Apache/2\.4\.49\b",
     "cves": ["CVE-2021-41773"], "confirmed": True,
     "fix": "Upgrade Apache httpd to 2.4.51 or later."},
    {"name": "Apache httpd 2.4.50", "where": "server", "pattern": r"Apache/2\.4\.50\b",
     "cves": ["CVE-2021-42013"], "confirmed": True,
     "fix": "Upgrade Apache httpd to 2.4.51 or later."},
    {"name": "Palo Alto GlobalProtect portal", "where": "body", "pattern": r"GlobalProtect",
     "cves": ["CVE-2024-3400"], "confirmed": False,
     "fix": "Confirm PAN-OS is on a fixed release (10.2.9-h1 / 11.0.4-h1 / 11.1.2-h3 or later)."},
    {"name": "Ivanti Connect Secure", "where": "body", "pattern": r"Ivanti Connect Secure|Pulse Secure",
     "cves": ["CVE-2023-46805", "CVE-2024-21887"], "confirmed": False,
     "fix": "Apply Ivanti's patch for your release and run the Integrity Checker Tool."},
    {"name": "Fortinet SSL VPN", "where": "body", "pattern": r"fgt_lang|FortiGate|/remote/login",
     "cves": ["CVE-2018-13379"], "confirmed": False,
     "fix": "Upgrade FortiOS and rotate VPN credentials if the device was ever exposed unpatched."},
]

for r in RULES:
    r["rx"] = re.compile(r["pattern"], re.I)


def match(server: str, powered_by: str, body: str) -> list[dict]:
    out = []
    for r in RULES:
        hay = {"server": f"{server} {powered_by}", "body": body}[r["where"]]
        if r["rx"].search(hay):
            out.append(r)
    return out
