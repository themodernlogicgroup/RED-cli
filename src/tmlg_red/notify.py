"""Act: route new, ranked findings to Slack, a generic webhook, or a ticket webhook."""
from __future__ import annotations

import json
import urllib.request

from .audit import AuditLog
from .findings import SEV_RANK
from .net import USER_AGENT

EMOJI = {"critical": ":red_circle:", "high": ":large_orange_circle:", "medium": ":large_yellow_circle:",
         "low": ":white_circle:", "info": ":white_circle:"}


def _post(url: str, payload: dict, audit: AuditLog | None, run_id: str | None, kind: str) -> bool:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    status, err = 0, None
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            status = r.status
            return 200 <= r.status < 300
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
        return False
    finally:
        if audit:
            # never log the full webhook URL (it is a secret)
            host = url.split("/")[2] if "://" in url else "?"
            audit.write("notify", run=run_id, channel=kind, host=host, status=status, error=err)


def select(findings: list[dict], min_severity: str = "medium", only_new: bool = True) -> list[dict]:
    floor = SEV_RANK.get(min_severity, 2)
    return [f for f in findings if SEV_RANK[f["severity"]] >= floor and (f["new"] or not only_new)]


def slack_payload(run: dict, findings: list[dict]) -> dict:
    lines = [f"*R.E.D* `{run['domain']}` · run `{run['run_id']}` · {len(findings)} finding(s) need attention"]
    for f in findings[:15]:
        tags = []
        if f["kev"]:
            tags.append("CISA KEV")
        if f.get("epss"):
            tags.append(f"EPSS {f['epss']:.2f}")
        if f.get("intel"):
            tags.append("seen in intel feeds")
        owner = f" → {f['owner']}" if f.get("owner") else ""
        cves = f" ({', '.join(f['cves'])})" if f.get("cves") else ""
        lines.append(f"{EMOJI[f['severity']]} *{f['severity'].upper()}* `{f['host']}` {f['title']}{cves}"
                     f"{' · ' + ', '.join(tags) if tags else ''}{owner}\n    _Fix:_ {f['fix']}")
    return {"text": "\n".join(lines)}


def route(run: dict, cfg: dict, audit: AuditLog | None = None, *, only_new: bool = True) -> dict:
    chosen = select(run["findings"], cfg.get("min_severity", "medium"), only_new)
    result = {"routed": len(chosen), "slack": False, "webhook": False, "tickets": 0}
    if not chosen:
        return result
    if cfg.get("slack_webhook"):
        result["slack"] = _post(cfg["slack_webhook"], slack_payload(run, chosen), audit, run["run_id"], "slack")
    if cfg.get("webhook"):
        payload = {"source": "tmlg-red", "run_id": run["run_id"], "domain": run["domain"], "findings": chosen}
        result["webhook"] = _post(cfg["webhook"], payload, audit, run["run_id"], "webhook")
    if cfg.get("ticket_webhook"):
        for f in chosen:
            if SEV_RANK[f["severity"]] >= SEV_RANK["high"]:
                if _post(cfg["ticket_webhook"], {"title": f"[R.E.D] {f['severity'].upper()} {f['host']}: {f['title']}",
                                                 "body": f"{f['detail']}\n\nFix: {f['fix']}", "finding": f},
                         audit, run["run_id"], "ticket"):
                    result["tickets"] += 1
    return result
