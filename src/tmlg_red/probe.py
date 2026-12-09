"""Probe: one light GET / per live in-scope host to fingerprint it."""
from __future__ import annotations

import re

from . import rules
from .findings import Finding
from .net import ScopedClient

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
}
TITLE_RX = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
LOGIN_RX = re.compile(r"<input[^>]+type=[\"']?password|sign[ -]?in|log[ -]?in", re.I)


def endpoints(client: ScopedClient, host: str, ip: str) -> list[tuple[str, int]]:
    pin = client.scope.pins.get(host)
    if pin and pin.scheme:
        return [(pin.scheme, pin.port or (443 if pin.scheme == "https" else 80))]
    return [("https", 443), ("http", 80)]


def probe_host(client: ScopedClient, host: str, ips: list[str]) -> tuple[dict, list[Finding]]:
    ip = ips[0]
    info: dict = {"host": host, "ip": ip, "live": False}
    findings: list[Finding] = []
    resp = None
    for scheme, port in endpoints(client, host, ip):
        try:
            resp = client.get(host, ip, scheme, port, "/", purpose="probe")
            info.update(scheme=scheme, port=port)
            break
        except OSError:
            continue
    if resp is None:
        return info, findings

    server, powered = resp.header("server"), resp.header("x-powered-by")
    m = TITLE_RX.search(resp.text)
    title = re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else ""
    info.update(live=True, status=resp.status, server=server, powered_by=powered, title=title,
                tls=resp.tls)
    owner = client.scope.owner_for(host)

    # Known-exploited product fingerprints
    for r in rules.match(server, powered, resp.text):
        findings.append(Finding(
            host=host, kind="cve", title=r["name"] + (" (vulnerable version)" if r["confirmed"] else ""),
            severity="high" if r["confirmed"] else "medium", cves=list(r["cves"]),
            detail=("Version banner matches a vulnerable release." if r["confirmed"]
                    else "Product with known-exploited CVEs is internet-facing; verify the version."),
            evidence=f"server={server!r}" if r["where"] == "server" else "matched page content",
            fix=r["fix"], owner=owner))

    # TLS
    if info.get("scheme") == "https":
        days = resp.tls.get("days_left")
        if resp.tls.get("verify_error"):
            findings.append(Finding(host=host, kind="tls", title="TLS certificate does not validate",
                                    severity="medium", detail=resp.tls["verify_error"],
                                    fix="Serve a certificate from a trusted CA that matches the hostname.",
                                    owner=owner))
        if days is not None and days < 0:
            findings.append(Finding(host=host, kind="tls", title="TLS certificate expired", severity="high",
                                    detail=f"expired {-days} days ago", fix="Renew the certificate.", owner=owner))
        elif days is not None and days < 21:
            findings.append(Finding(host=host, kind="tls", title="TLS certificate expires soon",
                                    severity="medium", detail=f"{days} days left",
                                    fix="Renew or automate renewal (ACME).", owner=owner))
    elif info.get("scheme") == "http" and not client.scope.target_for(host).lab:
        findings.append(Finding(host=host, kind="tls", title="Served over plain HTTP", severity="low",
                                fix="Redirect to HTTPS and enable HSTS.", owner=owner))

    # Headers
    missing = [label for h, label in SECURITY_HEADERS.items()
               if not resp.header(h) and not (h == "strict-transport-security" and info.get("scheme") != "https")]
    if missing:
        findings.append(Finding(host=host, kind="headers", title="Missing security headers", severity="low",
                                detail=", ".join(missing), fix="Add the missing headers at the edge or app.",
                                owner=owner))
    if re.search(r"\d+\.\d+", server + powered):
        findings.append(Finding(host=host, kind="banner", title="Version disclosed in banner", severity="info",
                                evidence=f"{server} {powered}".strip(),
                                fix="Hide version strings (ServerTokens Prod / server_tokens off).", owner=owner))

    # Login panels
    if LOGIN_RX.search(resp.text) and re.search(r"type=[\"']?password", resp.text, re.I):
        sev = "medium" if re.search(r"admin|manage|console|jenkins|grafana", host + title, re.I) else "low"
        info["login_panel"] = True
        findings.append(Finding(host=host, kind="login-panel", title="Login panel exposed to the internet",
                                severity=sev, detail=title or "password form on /",
                                fix="Put admin interfaces behind SSO/VPN or an IP allowlist; enforce MFA.",
                                owner=owner))
    return info, findings
