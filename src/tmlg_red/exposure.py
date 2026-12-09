"""Test: light, read-only exposure checks against verified, in-scope hosts.

Each check is a single GET of a well-known path with a content signature, so
soft-404 pages do not produce false positives. Bodies are read up to 4 KB and
never stored; evidence is redacted.
"""
from __future__ import annotations

import re

from .findings import Finding
from .net import ScopedClient

CHECKS = [
    {"path": "/.git/config", "sig": re.compile(r"^\s*\[core\]", re.M), "severity": "critical",
     "title": "Exposed .git/config", "fix": "Block /.git at the web server and rotate any secrets in history."},
    {"path": "/.env", "sig": re.compile(r"^[A-Z][A-Z0-9_]{2,}=.+", re.M), "severity": "critical",
     "title": "Exposed .env file", "fix": "Remove .env from the web root and rotate every credential in it."},
    {"path": "/.aws/credentials", "sig": re.compile(r"aws_access_key_id", re.I), "severity": "critical",
     "title": "Exposed AWS credentials file", "fix": "Remove the file and deactivate the keys in IAM now."},
    {"path": "/actuator/env", "sig": re.compile(r"\"(propertySources|activeProfiles)\""), "severity": "high",
     "title": "Spring Boot actuator /env exposed", "fix": "Disable or authenticate actuator endpoints."},
    {"path": "/server-status", "sig": re.compile(r"Apache Server Status", re.I), "severity": "medium",
     "title": "Apache server-status exposed", "fix": "Restrict mod_status to localhost."},
    {"path": "/phpinfo.php", "sig": re.compile(r"phpinfo\(\)|PHP Version", re.I), "severity": "medium",
     "title": "phpinfo() page exposed", "fix": "Delete phpinfo.php from production."},
    {"path": "/.DS_Store", "sig": re.compile(rb"\x00\x00\x00\x01Bud1".decode("latin-1")), "severity": "low",
     "title": "Exposed .DS_Store", "fix": "Delete .DS_Store files and block dotfiles."},
]

SECRET_RX = re.compile(r"(?i)((?:password|passwd|secret|token|key|url)[^=:\n]*[=:]\s*)(\S+)")


def redact(text: str, limit: int = 160) -> str:
    first = "\n".join(text.splitlines()[:3])
    first = SECRET_RX.sub(lambda m: m.group(1) + "****", first)
    first = re.sub(r"(https?://[^:/\s]+:)[^@\s]+@", r"\1****@", first)
    return first[:limit]


def test_host(client: ScopedClient, info: dict) -> list[Finding]:
    host, ip = info["host"], info["ip"]
    scheme, port = info.get("scheme", "https"), info.get("port", 443)
    out = []
    for c in CHECKS:
        try:
            r = client.get(host, ip, scheme, port, c["path"], purpose="exposure-test", max_body=4096)
        except OSError:
            continue
        if r.status != 200:
            continue
        text = r.body.decode("latin-1")
        if c["sig"].search(text):
            out.append(Finding(host=host, kind="exposed-file", title=c["title"], severity=c["severity"],
                               detail=f"{c['path']} returned 200 with matching content",
                               evidence=redact(text), fix=c["fix"], owner=client.scope.owner_for(host)))
    return out
