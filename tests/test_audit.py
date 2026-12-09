import json

from tmlg_red.audit import AuditLog


def test_chain_and_tamper(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    for i in range(5):
        log.write("request", url=f"https://a.example/{i}", status=200)
    assert log.verify() == (True, 5, "chain intact")

    # reopening continues the chain
    AuditLog(p).write("run.finish")
    assert AuditLog(p).verify()[0]

    lines = p.read_text().splitlines()
    e = json.loads(lines[2])
    e["status"] = 404
    lines[2] = json.dumps(e, sort_keys=True)
    p.write_text("\n".join(lines) + "\n")
    ok, n, msg = AuditLog(p).verify()
    assert not ok and n == 3 and "modified" in msg

    lines = p.read_text().splitlines()
    del lines[2]
    p.write_text("\n".join(lines) + "\n")
    assert not AuditLog(p).verify()[0]
