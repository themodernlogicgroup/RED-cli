import pytest

from tmlg_red.audit import AuditLog
from tmlg_red.exposure import redact
from tmlg_red.scan import NotVerified, ScanOptions, run_scan
from tmlg_red.scope import OutOfScope, load_scope, render_scope_file
from tmlg_red.workspace import Workspace


def kinds(run):
    return {(f["host"], f["title"]) for f in run["findings"]}


def test_passive_never_touches_targets(lab_scope):
    run = run_scan(lab_scope, "acme-lab.test", ScanOptions(profile="passive", offline=True))
    assert run["requests"] == 0
    assert "legacy.acme-lab.test" in run["skipped"]
    assert len(run["assets"]) == 7


def test_external_finds_kev_and_panel(lab_scope):
    run = run_scan(lab_scope, "acme-lab.test", ScanOptions(profile="external", offline=True))
    top = run["findings"][0]
    assert top["host"] == "vpn.acme-lab.test" and top["kev"] and top["severity"] == "critical"
    assert top["owner"] == "@it-ops"
    assert ("admin.acme-lab.test", "Login panel exposed to the internet") in kinds(run)
    assert not any(f["kind"] == "exposed-file" for f in run["findings"])
    assert run["live"] == 6


def test_active_finds_exposures_and_never_touches_excluded(lab_scope):
    run_scan(lab_scope, "acme-lab.test", ScanOptions(profile="external", offline=True))
    run = run_scan(lab_scope, "acme-lab.test", ScanOptions(profile="active", offline=True))
    k = kinds(run)
    assert ("staging.acme-lab.test", "Exposed .git/config") in k
    assert ("staging.acme-lab.test", "Exposed .env file") in k
    env = next(f for f in run["findings"] if f["title"] == "Exposed .env file")
    assert "hunter2" not in env["evidence"] and env["new"]
    ws = Workspace.for_scope(lab_scope)
    urls = [e.get("url", "") for e in AuditLog(ws.audit_path).entries()]
    assert urls and not any("legacy.acme-lab.test" in u for u in urls)
    assert AuditLog(ws.audit_path).verify()[0]
    assert run["evidence"] and run["evidence"][0].endswith(".md")


def test_diff_marks_only_new(lab_scope):
    run_scan(lab_scope, "acme-lab.test", ScanOptions(profile="external", offline=True))
    run = run_scan(lab_scope, "acme-lab.test", ScanOptions(profile="external", offline=True))
    assert run["new_assets"] == []
    assert not any(f["new"] for f in run["findings"])


def test_out_of_scope_refused(lab_scope):
    with pytest.raises(OutOfScope):
        run_scan(lab_scope, "google.com", ScanOptions(offline=True))


def test_active_requires_verification(tmp_path):
    p = tmp_path / "red.toml"
    p.write_text(render_scope_file("example.com", "J", "A", "2026-01-01T00:00:00Z"))
    scope = load_scope(str(p))
    with pytest.raises(NotVerified):
        run_scan(scope, "example.com", ScanOptions(profile="active", offline=True))
    assert not Workspace.for_scope(scope).audit_path.exists()  # refused before any traffic


def test_redact():
    out = redact("DB_PASSWORD=hunter2\nurl = https://u:s3cret@github.com/x\nAPI_TOKEN: abc")
    assert "hunter2" not in out and "s3cret" not in out and "abc" not in out
