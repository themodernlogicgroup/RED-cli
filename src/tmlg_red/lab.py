"""A local, deliberately-exposed lab so you can try R.E.D without touching anything real.

`red lab start` serves a fake company, acme-lab.test, on 127.0.0.1 only.
`red lab init` writes a red.toml that pins every lab host to that server.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DOMAIN = "acme-lab.test"
HOSTS = ["acme-lab.test", "www.acme-lab.test", "staging.acme-lab.test", "vpn.acme-lab.test",
         "admin.acme-lab.test", "api.acme-lab.test", "legacy.acme-lab.test"]
EXCLUDE = ["legacy.acme-lab.test"]
OWNERS = {"staging.*": "@platform-team", "vpn.*": "@it-ops", "admin.*": "@app-team"}

PAGE = "<html><head><title>{title}</title></head><body>{body}</body></html>"
SITES = {
    "acme-lab.test": {"server": "nginx", "title": "Acme Lab", "routes": {}},
    "www.acme-lab.test": {"server": "nginx/1.18.0", "title": "Acme Lab | Home", "routes": {}},
    "staging.acme-lab.test": {
        "server": "nginx/1.18.0", "title": "Acme Lab (staging)",
        "routes": {
            "/.git/config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n"
                            "\turl = https://deploy:ghp_FAKEFAKEFAKE@github.com/acme-lab/web.git\n",
            "/.env": "APP_ENV=staging\nDB_PASSWORD=hunter2-not-real\nSTRIPE_KEY=sk_test_FAKE\n",
        }},
    "vpn.acme-lab.test": {"server": "Apache/2.4.49 (Unix)", "title": "Remote Access", "routes": {}},
    "admin.acme-lab.test": {
        "server": "nginx", "title": "Acme Admin Console",
        "body": "<form action=/login method=post><input name=user><input type=password name=pw>"
                "<button>Sign in</button></form>", "routes": {}},
    "api.acme-lab.test": {
        "server": "nginx", "title": "", "headers": {"Strict-Transport-Security": "max-age=31536000",
                                                     "Content-Security-Policy": "default-src 'none'",
                                                     "X-Content-Type-Options": "nosniff",
                                                     "X-Frame-Options": "DENY"},
        "routes": {}},
    "legacy.acme-lab.test": {"server": "IIS/6.0", "title": "Legacy (out of scope)", "routes": {}},
}


class _Handler(BaseHTTPRequestHandler):
    server_version = "lab"
    sys_version = ""

    def log_message(self, *args):  # keep the terminal clean
        pass

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        site = SITES.get(host)
        if site is None:
            return self._send(404, "nginx", "not found", {})
        path = self.path.split("?")[0]
        if path in site["routes"]:
            return self._send(200, site["server"], site["routes"][path], site.get("headers", {}), "text/plain")
        if path == "/":
            body = PAGE.format(title=site["title"], body=site.get("body", "<h1>" + site["title"] + "</h1>"))
            return self._send(200, site["server"], body, site.get("headers", {}))
        return self._send(404, site["server"], PAGE.format(title="Not found", body="nope"), site.get("headers", {}))

    def do_POST(self):
        # stand-in for a Slack incoming webhook so `red scan --notify` can be tried offline
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(min(length, 1_000_000))
        if self.path.startswith("/_lab/"):
            return self._send(200, "lab", "ok", {}, "text/plain")
        return self._send(404, "lab", "not found", {}, "text/plain")

    def _send(self, code, server, body, headers, ctype="text/html"):
        data = body.encode()
        self.log_request(code)
        self.send_response_only(code)
        self.send_header("Date", self.date_time_string())
        self.send_header("Server", server)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


def make_server(port: int = 8088) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    srv.daemon_threads = True
    return srv


def pins(port: int) -> dict[str, str]:
    return {h: f"http://127.0.0.1:{port}" for h in HOSTS}
