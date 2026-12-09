"""On-disk state that lives next to red.toml in a .red/ directory."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .scope import Scope


class Workspace:
    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "runs").mkdir(exist_ok=True)
        (self.root / "cache").mkdir(exist_ok=True)
        (self.root / "evidence").mkdir(exist_ok=True)

    @classmethod
    def for_scope(cls, scope: Scope) -> "Workspace":
        override = os.environ.get("RED_HOME")
        return cls(Path(override) if override else scope.path.parent / ".red")

    @property
    def audit_path(self) -> Path:
        return self.root / "audit.jsonl"

    # ---- small JSON stores -------------------------------------------------
    def _read(self, name: str) -> dict:
        p = self.root / name
        return json.loads(p.read_text()) if p.exists() else {}

    def _write(self, name: str, data: dict) -> None:
        p = self.root / name
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
        tmp.replace(p)

    def verified(self) -> dict:
        return self._read("verified.json")

    def mark_verified(self, domain: str, method: str, at: str) -> None:
        d = self.verified()
        d[domain] = {"method": method, "at": at}
        self._write("verified.json", d)

    def tokens(self) -> dict:
        return self._read("tokens.json")

    def save_token(self, domain: str, token: str) -> None:
        d = self.tokens()
        d[domain] = token
        self._write("tokens.json", d)

    # ---- runs ---------------------------------------------------------------
    def run_dir(self, domain: str) -> Path:
        d = self.root / "runs" / domain
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save_run(self, run: dict) -> Path:
        p = self.run_dir(run["domain"]) / f"{run['run_id']}.json"
        p.write_text(json.dumps(run, indent=2))
        return p

    def runs(self, domain: str | None = None) -> list[dict]:
        base = self.root / "runs"
        dirs = [base / domain] if domain else [d for d in base.iterdir() if d.is_dir()]
        out = []
        for d in dirs:
            if d.exists():
                out += [json.loads(p.read_text()) for p in d.glob("*.json")]
        return sorted(out, key=lambda r: r["started_at"])

    def last_run(self, domain: str, before: str | None = None) -> dict | None:
        runs = [r for r in self.runs(domain) if before is None or r["run_id"] != before]
        return runs[-1] if runs else None

    def get_run(self, run_id: str) -> dict | None:
        for r in self.runs():
            if r["run_id"] == run_id or r["run_id"].startswith(run_id):
                return r
        return None
