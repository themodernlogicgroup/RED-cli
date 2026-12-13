"""R.E.D Intel via the FalconCore News API (paid plans).

Configure with FALCONCORE_API_KEY (and optionally FALCONCORE_API_URL), or in
red.toml:

    [falconcore]
    api_key = "fcn_live_..."     # prefer the env var; keep keys out of git
    api_url = "https://ouayjckjnqqojyguzpcc.supabase.co/functions/v1/threat-intel/v1"
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .audit import AuditLog
from .net import USER_AGENT

DEFAULT_URL = "https://ouayjckjnqqojyguzpcc.supabase.co/functions/v1/threat-intel/v1"


class FalconCoreError(Exception):
    pass


class FalconCore:
    def __init__(self, api_key: str, api_url: str = DEFAULT_URL, audit: AuditLog | None = None,
                 run_id: str | None = None, timeout: float = 20):
        self.api_key = api_key
        self.api_url = api_url.rstrip("/")
        self.audit = audit
        self.run_id = run_id
        self.timeout = timeout

    @classmethod
    def from_config(cls, cfg: dict | None = None, **kw) -> "FalconCore | None":
        cfg = cfg or {}
        key = os.environ.get("FALCONCORE_API_KEY") or cfg.get("api_key")
        if not key:
            return None
        url = os.environ.get("FALCONCORE_API_URL") or cfg.get("api_url") or DEFAULT_URL
        return cls(key, url, **kw)

    def _call(self, method: str, path: str, *, params: dict | None = None, body: dict | None = None,
              retries: int = 2):
        url = self.api_url + path
        if params:
            q = {k: v for k, v in params.items() if v not in (None, "")}
            if q:
                url += "?" + urllib.parse.urlencode(q)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.api_key}", "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": USER_AGENT})
        status, err = 0, None
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                status = r.status
                return json.loads(r.read().decode("utf-8", "replace") or "{}")
        except urllib.error.HTTPError as e:
            status = e.code
            if e.code == 429 and retries > 0:
                time.sleep(min(int(e.headers.get("Retry-After", "2") or 2), 30))
                return self._call(method, path, params=params, body=body, retries=retries - 1)
            try:  # API errors look like {"error": {"code", "message"}}
                detail = json.loads(e.read().decode("utf-8", "replace")).get("error", {}).get("message")
            except Exception:
                detail = None
            msg = {401: "invalid FalconCore API key",
                   402: "your FalconCore plan does not include this feature",
                   403: "your FalconCore plan does not include this feature",
                   429: "FalconCore rate limit reached"}.get(e.code, f"FalconCore API error {e.code}" + (f": {detail}" if detail else ""))
            err = msg
            raise FalconCoreError(msg) from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            err = f"{type(e).__name__}: {e}"
            raise FalconCoreError(f"FalconCore unreachable: {e}") from None
        finally:
            if self.audit:
                self.audit.write("intel", run=self.run_id, provider="falconcore", method=method,
                                 url=url.split("?")[0], status=status, error=err)

    # ---- endpoints --------------------------------------------------------------
    def lookup(self, ips=(), domains=(), cves=()) -> dict[str, list[dict]]:
        """Bulk indicator lookup. Returns {indicator: [match, ...]} for indicators with matches."""
        out: dict[str, list[dict]] = {}
        items = [("ips", i) for i in ips] + [("domains", d) for d in domains] + [("cves", c) for c in cves]
        for start in range(0, len(items), 500):
            chunk = items[start:start + 500]
            body = {"ips": [], "domains": [], "cves": []}
            for k, v in chunk:
                body[k].append(v)
            data = self._call("POST", "/intel/lookup", body=body)
            for r in data.get("results", []):
                if r.get("matches"):
                    out[r["indicator"]] = r["matches"]
        return out

    def actors(self, q: str | None = None, since: str | None = None, cve: str | None = None,
               max_pages: int = 5) -> list[dict]:
        out, page = [], 1
        while page and page <= max_pages:
            data = self._call("GET", "/actors", params={"q": q, "since": since, "cve": cve, "page": page})
            out += data.get("actors", [])
            page = data.get("next_page")
        return out

    def actor(self, actor_id: str) -> dict:
        return self._call("GET", "/actors/" + urllib.parse.quote(actor_id, safe=""))

    def news(self, since: str | None = None, cve: str | None = None, actor: str | None = None,
             limit: int = 20) -> list[dict]:
        return self._call("GET", "/news", params={"since": since, "cve": cve, "actor": actor,
                                                  "limit": limit}).get("items", [])
