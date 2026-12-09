"""Scope-guarded network access.

`ScopedClient` is the only way R.E.D talks to target hosts. Every call checks
the host against the scope, waits for the global rate limiter and writes an
audit entry, whether it succeeds or fails. `intel_get` is for third-party intel
sources (crt.sh, CISA KEV, FIRST EPSS, DNS-over-HTTPS) which never touch targets.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__
from .audit import AuditLog
from .scope import OutOfScope, Scope

USER_AGENT = f"tmlg-red/{__version__} (+https://www.themodernlogicgroup.com/red; authorized-scan)"
MAX_BODY = 64 * 1024


class RateLimiter:
    def __init__(self, per_second: float):
        self.interval = 1.0 / per_second if per_second > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if not self.interval:
            return
        with self._lock:
            t = time.monotonic()
            start = max(t, self._next)
            self._next = start + self.interval
        if start > t:
            time.sleep(start - t)


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    tls: dict = field(default_factory=dict)
    elapsed_ms: int = 0

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip, port, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip
        self._ctx = context

    def connect(self):
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(raw, server_hostname=self.host)


def _cert_info(sock) -> dict:
    try:
        cert = sock.getpeercert()
    except Exception:
        return {}
    if not cert:
        return {}
    not_after = cert.get("notAfter")
    info = {"issuer": dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "")}
    if not_after:
        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        info["not_after"] = exp.isoformat()
        info["days_left"] = (exp - datetime.now(timezone.utc)).days
    return info


class ScopedClient:
    def __init__(self, scope: Scope, audit: AuditLog, run_id: str):
        self.scope = scope
        self.audit = audit
        self.run_id = run_id
        self.limiter = RateLimiter(scope.rate_limit)
        self.requests = 0
        self._lock = threading.Lock()

    # ---- resolution -------------------------------------------------------
    def resolve(self, host: str) -> list[str]:
        """Resolve host to IPs (honouring pins). DNS lookups are passive and allowed for any
        host under a declared target, including excluded ones (they are listed, never contacted)."""
        if self.scope.target_for(host) is None:
            raise OutOfScope(f"refusing to resolve {host}: outside declared targets")
        pin = self.scope.pins.get(host.lower())
        if pin:
            return [pin.ip]
        target = self.scope.target_for(host)
        if target is not None and target.lab:
            return []  # lab hosts only exist through pins
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError):
            return []
        return sorted({i[4][0] for i in infos})

    def _guard(self, host: str, ip: str) -> None:
        target = self.scope.check(host)  # raises OutOfScope
        if target.lab and not ipaddress.ip_address(ip).is_loopback:
            raise OutOfScope(f"lab host {host} resolved to non-loopback {ip}; refusing")

    # ---- HTTP ---------------------------------------------------------------
    def get(self, host: str, ip: str, scheme: str, port: int, path: str = "/",
            *, purpose: str = "probe", max_body: int = MAX_BODY) -> Response:
        self._guard(host, ip)
        self.limiter.wait()
        url = f"{scheme}://{host}{'' if port in (80, 443) else f':{port}'}{path}"
        started = time.monotonic()
        status, err, tls = 0, None, {}
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                try:
                    conn = _PinnedHTTPS(host, ip, port, self.scope.timeout, ctx)
                    conn.connect()
                except ssl.SSLError as e:
                    tls["verify_error"] = str(getattr(e, "verify_message", "") or e)
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    conn = _PinnedHTTPS(host, ip, port, self.scope.timeout, ctx)
                    conn.connect()
                tls.update(_cert_info(conn.sock))
            else:
                conn = _PinnedHTTP(host, ip, port, self.scope.timeout)
            conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*",
                                               "Connection": "close"})
            resp = conn.getresponse()
            status = resp.status
            headers = {k.lower(): v for k, v in resp.getheaders()}
            body = resp.read(max_body)
            conn.close()
            return Response(url, status, headers, body, tls, int((time.monotonic() - started) * 1000))
        except (OSError, http.client.HTTPException) as e:
            err = f"{type(e).__name__}: {e}"
            raise
        finally:
            with self._lock:
                self.requests += 1
            self.audit.write("request", run=self.run_id, purpose=purpose, method="GET", url=url,
                             ip=ip, status=status, error=err)


def intel_get(url: str, audit: AuditLog | None = None, *, run_id: str | None = None,
              timeout: float = 20, headers: dict | None = None):
    """GET JSON from a third-party intel source (never a target)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    status, err = 0, None
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status = r.status
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
        raise
    finally:
        if audit is not None:
            audit.write("intel", run=run_id, method="GET", url=url, status=status, error=err)
