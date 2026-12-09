"""Scope file (red.toml): what you own or are authorized to test.

Nothing in R.E.D touches a host that is not inside a declared target,
and nothing touches an excluded host. Out-of-scope hosts may be *listed*
(e.g. from certificate transparency) but are never contacted.
"""
from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

DEFAULT_SCOPE_FILE = "red.toml"
LAB_TLDS = (".test", ".localhost", ".example", ".invalid")


class ScopeError(Exception):
    """Raised when a scope file is missing or invalid."""


class OutOfScope(Exception):
    """Raised when an action would touch a host outside the declared scope."""


@dataclass
class Pin:
    """Static resolution for a host: an IP, optionally with a fixed scheme and port."""

    ip: str
    scheme: str | None = None
    port: int | None = None

    @classmethod
    def parse(cls, value: str) -> "Pin":
        scheme = port = None
        rest = value.strip()
        if "://" in rest:
            scheme, rest = rest.split("://", 1)
        if rest.count(":") == 1:
            rest, p = rest.split(":")
            port = int(p)
        ipaddress.ip_address(rest)  # validates
        return cls(ip=rest, scheme=scheme, port=port)


@dataclass
class Target:
    domain: str
    exclude: list[str] = field(default_factory=list)
    seeds: list[str] = field(default_factory=list)
    lab: bool = False

    def covers(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return host == self.domain or host.endswith("." + self.domain)

    def excludes(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(fnmatch.fnmatch(host, pat.lower()) for pat in self.exclude)


@dataclass
class Scope:
    path: Path
    org: str
    owner: str
    statement: str
    attested_at: str
    targets: list[Target]
    pins: dict[str, Pin] = field(default_factory=dict)
    owners: dict[str, str] = field(default_factory=dict)
    rate_limit: float = 5.0
    timeout: float = 8.0
    concurrency: int = 8
    notify: dict = field(default_factory=dict)
    intel: dict = field(default_factory=dict)
    falconcore: dict = field(default_factory=dict)

    # ---- lookups -------------------------------------------------------
    def target_for(self, host: str) -> Target | None:
        matches = [t for t in self.targets if t.covers(host)]
        return max(matches, key=lambda t: len(t.domain)) if matches else None

    def get_target(self, domain: str) -> Target:
        t = self.target_for(domain)
        if t is None or t.domain != domain.lower().rstrip("."):
            raise OutOfScope(
                f"{domain} is not a declared target in {self.path.name}. "
                f"Add it with `red init {domain}` only if you own it or are authorized to test it."
            )
        return t

    def in_scope(self, host: str) -> bool:
        t = self.target_for(host)
        return t is not None and not t.excludes(host)

    def check(self, host: str) -> Target:
        """Return the target covering host, or raise OutOfScope."""
        t = self.target_for(host)
        if t is None:
            raise OutOfScope(f"{host} is outside every declared target")
        if t.excludes(host):
            raise OutOfScope(f"{host} matches an exclude rule for {t.domain}")
        return t

    def owner_for(self, host: str) -> str | None:
        for pattern, owner in self.owners.items():
            if fnmatch.fnmatch(host, pattern):
                return owner
        return None


def _parse(path: Path, data: dict) -> Scope:
    auth = data.get("authorization") or {}
    if not auth.get("owner") or not auth.get("attested_at"):
        raise ScopeError(
            f"{path}: [authorization] needs `owner` and `attested_at`. "
            "Run `red init <domain>` to create an attested scope file."
        )
    targets = []
    for raw in data.get("targets") or []:
        domain = str(raw.get("domain", "")).lower().strip().rstrip(".")
        if not domain or "*" in domain or "/" in domain:
            raise ScopeError(f"{path}: invalid target domain {raw.get('domain')!r}")
        lab = bool(raw.get("lab", False))
        if lab and not domain.endswith(LAB_TLDS):
            raise ScopeError(f"{path}: lab targets must use a reserved TLD ({', '.join(LAB_TLDS)})")
        targets.append(
            Target(
                domain=domain,
                exclude=list(raw.get("exclude") or []),
                seeds=[s.lower() for s in raw.get("seeds") or []],
                lab=lab,
            )
        )
    if not targets:
        raise ScopeError(f"{path}: no [[targets]] declared")
    settings = data.get("settings") or {}
    pins = {h.lower(): Pin.parse(v) for h, v in (data.get("pins") or {}).items()}
    return Scope(
        path=path,
        org=(data.get("org") or {}).get("name", ""),
        owner=auth["owner"],
        statement=auth.get("statement", ""),
        attested_at=str(auth["attested_at"]),
        targets=targets,
        pins=pins,
        owners=dict(data.get("owners") or {}),
        rate_limit=float(settings.get("rate_limit", 5.0)),
        timeout=float(settings.get("timeout", 8.0)),
        concurrency=int(settings.get("concurrency", 8)),
        notify=dict(data.get("notify") or {}),
        intel=dict(data.get("intel") or {}),
        falconcore=dict(data.get("falconcore") or {}),
    )


def find_scope_file(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.exists():
            raise ScopeError(f"scope file not found: {p}")
        return p
    cur = Path.cwd()
    for d in (cur, *cur.parents):
        p = d / DEFAULT_SCOPE_FILE
        if p.exists():
            return p
    raise ScopeError("no red.toml found. Run `red init <domain>` in your project directory first.")


def load_scope(explicit: str | None = None) -> Scope:
    path = find_scope_file(explicit)
    with path.open("rb") as fh:
        try:
            data = tomllib.load(fh)
        except tomllib.TOMLDecodeError as e:
            raise ScopeError(f"{path}: {e}") from e
    return _parse(path, data)


def render_scope_file(domain: str, owner: str, org: str, attested_at: str, *, lab: bool = False,
                      seeds: list[str] | None = None, pins: dict[str, str] | None = None,
                      owners: dict[str, str] | None = None) -> str:
    def q(s: str) -> str:
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

    lines = [
        "# R.E.D scope file. Only hosts under these targets are ever contacted.",
        "# Declare only assets you own or are explicitly authorized to test.",
        "",
        "[org]",
        f"name = {q(org)}",
        "",
        "[authorization]",
        f"owner = {q(owner)}",
        'statement = "I own the assets below or have written authorization to test them."',
        f"attested_at = {q(attested_at)}",
        "",
        "[[targets]]",
        f"domain = {q(domain)}",
        "exclude = []        # e.g. [\"vpn.example.com\", \"*.legacy.example.com\"]",
    ]
    if seeds:
        lines.append("seeds = [" + ", ".join(q(s) for s in seeds) + "]")
    else:
        lines.append("seeds = []          # hosts you already know about")
    if lab:
        lines.append("lab = true")
    lines += [
        "",
        "[settings]",
        "rate_limit = 5      # requests per second, across all hosts",
        "timeout = 8",
        "concurrency = 8",
        "",
        "[notify]",
        'slack_webhook = ""  # https://hooks.slack.com/services/...',
        'webhook = ""        # generic JSON webhook (SIEM, ticketing, Jarvis, ...)',
        'min_severity = "medium"',
        "",
        "[intel]",
        "ip_feeds = []       # plain-text IP/CIDR blocklists (URLs or file paths)",
        "",
        "[falconcore]        # R.E.D Intel via FalconCore News (paid plans)",
        "# api_key is read from the FALCONCORE_API_KEY env var; avoid committing it here.",
        '# api_url = "https://ouayjckjnqqojyguzpcc.supabase.co/functions/v1/threat-intel/v1"  # default; override if needed',
        "",
        "[owners]            # glob -> owner, used to route findings",
    ]
    for k, v in (owners or {}).items():
        lines.append(f"{q(k)} = {q(v)}")
    lines += ["", "[pins]              # optional static resolution: host = \"ip\" or \"http://ip:port\""]
    for k, v in (pins or {}).items():
        lines.append(f"{q(k)} = {q(v)}")
    return "\n".join(lines) + "\n"
