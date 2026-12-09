"""Discover: build the asset inventory from passive sources only."""
from __future__ import annotations

import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from .net import ScopedClient, intel_get

# Small, polite wordlist of very common names (DNS lookups only).
COMMON = [
    "www", "api", "app", "admin", "portal", "dev", "staging", "stage", "test", "qa", "beta",
    "vpn", "remote", "mail", "smtp", "webmail", "git", "gitlab", "jenkins", "ci", "grafana",
    "status", "docs", "auth", "sso", "login", "cdn", "static", "assets", "shop", "blog",
]


def crtsh(domain: str, client: ScopedClient) -> set[str]:
    url = "https://crt.sh/?q=" + urllib.parse.quote(f"%.{domain}") + "&output=json"
    data = intel_get(url, client.audit, run_id=client.run_id, timeout=45)
    names: set[str] = set()
    for row in data or []:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if n == domain or n.endswith("." + domain):
                names.add(n)
    return names


def discover(domain: str, client: ScopedClient, *, use_ct: bool = True,
             wordlist: bool = True, log=lambda *_: None) -> dict:
    """Return {"hosts": {host: {"ips": [...], "in_scope": bool, "sources": [...]}}, "errors": [...]}"""
    scope = client.scope
    target = scope.get_target(domain)
    found: dict[str, set[str]] = {}

    def add(h: str, src: str):
        found.setdefault(h, set()).add(src)

    add(domain, "target")
    for s in target.seeds:
        if target.covers(s):
            add(s, "seed")
    for h in scope.pins:
        if target.covers(h):
            add(h, "pin")

    errors = []
    if use_ct and not target.lab:
        try:
            for h in crtsh(domain, client):
                add(h, "ct")
        except Exception as e:  # network or parse failure: keep going
            errors.append(f"crt.sh: {e}")
            log(f"crt.sh unavailable ({type(e).__name__}); continuing with DNS sources")
    if wordlist and not target.lab:
        for w in COMMON:
            add(f"{w}.{domain}", "wordlist")

    def res(h):
        return h, client.resolve(h)

    hosts = {}
    with ThreadPoolExecutor(max_workers=16) as ex:
        for h, ips in ex.map(res, sorted(found)):
            srcs = found[h]
            if not ips and srcs == {"wordlist"}:
                continue  # guessed name that does not exist
            hosts[h] = {"ips": ips, "in_scope": scope.in_scope(h), "sources": sorted(srcs)}
    return {"hosts": hosts, "errors": errors}
