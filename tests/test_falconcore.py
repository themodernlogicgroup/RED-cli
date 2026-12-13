import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tmlg_red.falconcore import FalconCore, FalconCoreError
from tmlg_red.scan import ScanOptions, run_scan

ACTOR = {"id": "apt28", "name": "APT28", "aliases": ["Fancy Bear"], "country": "RU", "cves": ["CVE-2021-41773"]}


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _auth(self):
        if self.headers.get("Authorization") != "Bearer fcn_live_test":
            self._json(401, {"error": "bad key"})
            return False
        return True

    def do_POST(self):
        if not self._auth():
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        results = []
        for d in body["domains"]:
            if d == "staging.acme-lab.test":
                results.append({"indicator": d, "type": "domain", "matches": [
                    {"confidence": 80, "actors": ["apt28"], "last_seen": "2026-12-01", "source": "fc"}]})
        for c in body["cves"]:
            results.append({"indicator": c, "type": "cve", "matches": [{"actors": ["apt28"]}]})
        self._json(200, {"results": results})

    def do_GET(self):
        if not self._auth():
            return
        if self.path.startswith("/v1/actors/apt28"):
            return self._json(200, ACTOR)
        if self.path.startswith("/v1/actors"):
            return self._json(200, {"actors": [ACTOR], "next_page": None})
        if self.path.startswith("/v1/news"):
            return self._json(200, {"items": [{"title": "t", "url": "u", "published_at": "2026-12-01"}]})
        self._json(404, {})


@pytest.fixture
def fake_fc():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/v1"
    srv.shutdown()


def test_client_endpoints(fake_fc):
    fc = FalconCore("fcn_live_test", fake_fc)
    assert fc.actor("apt28")["name"] == "APT28"
    assert fc.actors(q="fancy")[0]["id"] == "apt28"
    assert fc.news(limit=1)[0]["title"] == "t"
    assert "staging.acme-lab.test" in fc.lookup(domains=["staging.acme-lab.test", "x.test"])
    with pytest.raises(FalconCoreError, match="invalid"):
        FalconCore("wrong", fake_fc).actors()


def test_scan_enriches_with_falconcore(lab_scope, fake_fc, monkeypatch):
    monkeypatch.setenv("FALCONCORE_API_KEY", "fcn_live_test")
    monkeypatch.setenv("FALCONCORE_API_URL", fake_fc)
    run = run_scan(lab_scope, "acme-lab.test", ScanOptions(profile="external"))
    vpn = next(f for f in run["findings"] if f["host"] == "vpn.acme-lab.test" and f["kev"])
    assert any("apt28" in i for i in vpn["intel"])
    staging = [f for f in run["findings"] if f["host"] == "staging.acme-lab.test"]
    assert all(any("apt28" in i for i in f["intel"]) for f in staging)


def test_cli_actor_by_alias(fake_fc, monkeypatch, tmp_path, capsys):
    from tmlg_red.cli import main
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FALCONCORE_API_KEY", "fcn_live_test")
    monkeypatch.setenv("FALCONCORE_API_URL", fake_fc)
    assert main(["intel", "actor", "apt28"]) == 0
    assert "APT28" in capsys.readouterr().out
    assert main(["intel", "actor", "fancy", "bear"]) == 0
