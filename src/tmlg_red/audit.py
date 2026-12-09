"""Tamper-evident audit log.

Every outbound request and every run is appended to .red/audit.jsonl.
Each entry carries the SHA-256 of the previous entry, so editing or deleting
a line breaks the chain and `red audit verify` reports it.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _actor() -> str:
    try:
        return f"{getpass.getuser()}@{socket.gethostname()}"
    except Exception:  # pragma: no cover
        return "unknown"


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._actor = _actor()
        self._prev = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = None
        with self.path.open() as fh:
            for line in fh:
                if line.strip():
                    last = line
        return json.loads(last)["hash"] if last else GENESIS

    def write(self, action: str, **fields) -> dict:
        with self._lock:
            entry = {"ts": now(), "actor": self._actor, "action": action, **fields, "prev": self._prev}
            entry["hash"] = _digest(entry)
            with self.path.open("a") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            self._prev = entry["hash"]
            return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open() as fh:
            return [json.loads(l) for l in fh if l.strip()]

    def verify(self) -> tuple[bool, int, str]:
        """Return (ok, entries_checked, message)."""
        prev = GENESIS
        n = 0
        for n, e in enumerate(self.entries(), 1):
            if e.get("prev") != prev:
                return False, n, f"entry {n}: chain broken (prev hash mismatch)"
            if _digest(e) != e.get("hash"):
                return False, n, f"entry {n}: contents modified (hash mismatch)"
            prev = e["hash"]
        return True, n, "chain intact"
