import pytest

from tmlg_red.scope import OutOfScope, ScopeError, load_scope, render_scope_file


def write(tmp_path, text):
    p = tmp_path / "red.toml"
    p.write_text(text)
    return str(p)


def test_in_and_out_of_scope(tmp_path):
    text = render_scope_file("acme.com", "Jane <j@acme.com>", "Acme", "2026-01-01T00:00:00Z")
    text = text.replace("exclude = []", 'exclude = ["vpn.acme.com", "*.legacy.acme.com"]', 1)
    s = load_scope(write(tmp_path, text))
    assert s.in_scope("acme.com")
    assert s.in_scope("app.acme.com")
    assert not s.in_scope("vpn.acme.com")
    assert not s.in_scope("old.legacy.acme.com")
    assert not s.in_scope("acme.com.evil.net")
    assert not s.in_scope("notacme.com")
    with pytest.raises(OutOfScope):
        s.check("google.com")
    with pytest.raises(OutOfScope):
        s.get_target("app.acme.com")  # subdomains are not separate targets


def test_requires_attestation(tmp_path):
    with pytest.raises(ScopeError):
        load_scope(write(tmp_path, '[[targets]]\ndomain = "acme.com"\n'))


def test_lab_requires_reserved_tld(tmp_path):
    text = render_scope_file("acme.com", "J", "A", "2026-01-01T00:00:00Z", lab=True)
    with pytest.raises(ScopeError):
        load_scope(write(tmp_path, text))


def test_rejects_wildcard_target(tmp_path):
    text = render_scope_file("*.acme.com", "J", "A", "2026-01-01T00:00:00Z")
    with pytest.raises(ScopeError):
        load_scope(write(tmp_path, text))
