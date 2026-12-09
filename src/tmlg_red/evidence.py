"""Prove: export audit evidence for a run, mapped to SOC 2 and GDPR controls."""
from __future__ import annotations

import json
from pathlib import Path

from .audit import AuditLog

CONTROLS = {
    "soc2": [
        ("CC7.1", "Detection and monitoring procedures identify configuration changes that introduce "
                  "vulnerabilities and susceptibility to newly discovered vulnerabilities.",
         "Scheduled external attack-surface scan with diff against the previous run; findings enriched "
         "with CISA KEV and EPSS."),
        ("CC7.2", "System components are monitored for anomalies indicative of malicious acts or errors.",
         "New internet-facing assets and exposures are detected and routed to owners."),
        ("CC4.1", "Ongoing and/or separate evaluations ascertain whether controls are present and functioning.",
         "Each run is recorded in a hash-chained audit log; chain verification result included below."),
    ],
    "gdpr": [
        ("Art. 32(1)(d)", "A process for regularly testing, assessing and evaluating the effectiveness of "
                          "technical and organisational measures.",
         "Recurring, scope-restricted external testing with retained results and audit trail."),
    ],
}


def export(run: dict, audit: AuditLog, out_dir: Path, frameworks: list[str]) -> list[Path]:
    ok, count, msg = audit.verify()
    run_entries = [e for e in audit.entries() if e.get("run") == run["run_id"]]
    sev = {}
    for f in run["findings"]:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    controls = [(fw, c) for fw in frameworks for c in CONTROLS[fw]]
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = out_dir / f"{run['run_id']}"

    data = {
        "run_id": run["run_id"], "domain": run["domain"], "profile": run["profile"],
        "started_at": run["started_at"], "finished_at": run["finished_at"],
        "authorization": run["authorization"],
        "assets": len(run["assets"]), "live_hosts": run["live"], "requests_to_targets": run["requests"],
        "findings_by_severity": sev,
        "audit": {"entries_for_run": len(run_entries), "chain_ok": ok, "chain_entries": count,
                  "chain_message": msg, "head_hash": audit.entries()[-1]["hash"] if count else None},
        "controls": [{"framework": fw, "id": c[0], "criterion": c[1], "evidence": c[2]} for fw, c in controls],
    }
    (stem.with_suffix(".json")).write_text(json.dumps(data, indent=2))

    md = [f"# R.E.D evidence: {run['domain']} ({run['run_id']})", "",
          f"- Profile: `{run['profile']}`",
          f"- Window: {run['started_at']} → {run['finished_at']}",
          f"- Authorized by: {run['authorization']['owner']} (attested {run['authorization']['attested_at']})",
          f"- Assets inventoried: {len(run['assets'])}, live hosts: {run['live']}, "
          f"requests to targets: {run['requests']}",
          f"- Findings: " + (", ".join(f"{v} {k}" for k, v in sev.items()) or "none"),
          f"- Audit chain: {'intact' if ok else 'BROKEN'} ({count} entries, {len(run_entries)} for this run)",
          "", "## Control mapping", "", "| Framework | Control | Evidence |", "|---|---|---|"]
    for fw, c in controls:
        md.append(f"| {fw.upper()} | {c[0]} | {c[2]} |")
    (stem.with_suffix(".md")).write_text("\n".join(md) + "\n")
    return [stem.with_suffix(".md"), stem.with_suffix(".json")]
