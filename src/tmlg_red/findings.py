from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    host: str
    kind: str            # e.g. exposed-file, kev-cve, tls, headers, login-panel
    title: str
    severity: str
    detail: str = ""
    evidence: str = ""   # always redacted
    fix: str = ""
    cves: list[str] = field(default_factory=list)
    kev: bool = False
    epss: float | None = None
    intel: list[str] = field(default_factory=list)
    owner: str | None = None
    new: bool = False
    score: float = 0.0

    @property
    def id(self) -> str:
        return hashlib.sha1(f"{self.host}|{self.kind}|{self.title}".encode()).hexdigest()[:12]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["id"] = self.id
        return d

    def rank(self) -> float:
        """Exploitability-first: known-exploited beats raw severity, EPSS breaks ties."""
        s = SEV_RANK[self.severity] * 10.0
        if self.kev:
            s += 25
        if self.epss:
            s += self.epss * 10
        if self.intel:
            s += 5
        if self.new:
            s += 1
        self.score = round(s, 2)
        return self.score
