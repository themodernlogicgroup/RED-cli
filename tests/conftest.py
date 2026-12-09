import socket
import threading

import pytest

from tmlg_red import lab
from tmlg_red.scope import load_scope, render_scope_file


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="session")
def lab_port():
    port = free_port()
    srv = lab.make_server(port)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield port
    srv.shutdown()


@pytest.fixture
def lab_scope(tmp_path, lab_port, monkeypatch):
    monkeypatch.delenv("RED_HOME", raising=False)
    monkeypatch.delenv("FALCONCORE_API_KEY", raising=False)
    text = render_scope_file(lab.DOMAIN, "Test <t@example.test>", "Lab", "2026-12-09T00:00:00Z", lab=True,
                             seeds=[h for h in lab.HOSTS if h != lab.DOMAIN], pins=lab.pins(lab_port),
                             owners=lab.OWNERS)
    text = text.replace("exclude = []", 'exclude = ["legacy.acme-lab.test"]', 1)
    text = text.replace("rate_limit = 5", "rate_limit = 200")
    p = tmp_path / "red.toml"
    p.write_text(text)
    return load_scope(str(p))


@pytest.fixture(autouse=True)
def no_internet(monkeypatch):
    """Tests never reach third-party intel sources."""
    def boom(*a, **k):
        raise OSError("network disabled in tests")
    monkeypatch.setattr("tmlg_red.intel.intel_get", boom)
    monkeypatch.setattr("tmlg_red.discover.intel_get", boom)
