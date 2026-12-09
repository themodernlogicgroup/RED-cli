"""The R.E.D pipeline: Discover → Probe → Test → Enrich → Act → Prove."""
from __future__ import annotations

import ipaddress
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone

from .audit import AuditLog, now
from .discover import discover
from .evidence import export
from .exposure import test_host
from .falconcore import FalconCore, FalconCoreError
from .findings import Finding
from .intel import Intel, ip_hits
from .net import ScopedClient
from .notify import route
from .probe import probe_host
from .scope import OutOfScope, Scope
from .workspace import Workspace

PROFILES = {
    "passive": "inventory only (CT logs + DNS); never contacts target hosts",
    "external": "passive + one light GET / per live host (fingerprint, TLS, headers, login panels)",
    "active": "external + read-only exposure checks (.git, .env, ...); requires a verified domain",
}


class NotVerified(Exception):
    pass


@dataclass
class ScanOptions:
    profile: str = "external"
    notify: bool = False
    offline: bool = False
    use_ct: bool = True
    wordlist: bool = True
    frameworks: tuple = ("soc2",)


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("r%Y%m%d-%H%M%S-") + secrets.token_hex(2)


def is_verified(scope: Scope, ws: Workspace, domain: str) -> bool:
    t = scope.get_target(domain)
    return t.lab or domain in ws.verified()


def run_scan(scope: Scope, domain: str, opts: ScanOptions, log=lambda stage, msg: None) -> dict:
    if opts.profile not in PROFILES:
        raise ValueError(f"unknown profile {opts.profile!r}; choose from {', '.join(PROFILES)}")
    domain = domain.lower().rstrip(".")
    target = scope.get_target(domain)  # raises OutOfScope
    ws = Workspace.for_scope(scope)
    if opts.profile == "active" and not is_verified(scope, ws, domain):
        raise NotVerified(f"{domain} is not verified. Active tests need proof of ownership: run `red verify {domain}`.")

    audit = AuditLog(ws.audit_path)
    run_id = new_run_id()
    started = now()
    audit.write("run.start", run=run_id, domain=domain, profile=opts.profile,
                authorized_by=scope.owner, attested_at=scope.attested_at)
    client = ScopedClient(scope, audit, run_id)
    prev = ws.last_run(domain)

    # 1. Discover -----------------------------------------------------------------
    inv = discover(domain, client, use_ct=opts.use_ct and not opts.offline, wordlist=opts.wordlist,
                   log=lambda m: log("discover", m))
    hosts = inv["hosts"]
    resolved = {h: v for h, v in hosts.items() if v["ips"]}
    prev_assets = set(prev["assets"]) if prev else set()
    new_assets = sorted(set(hosts) - prev_assets) if prev else []
    skipped = sorted(h for h, v in hosts.items() if not v["in_scope"])
    log("discover", {"subdomains": len(hosts), "resolved": len(resolved), "new": len(new_assets),
                     "first_run": prev is None, "skipped": skipped})

    # 2. Probe ----------------------------------------------------------------------
    infos: dict[str, dict] = {}
    findings: list[Finding] = []
    if opts.profile in ("external", "active"):
        todo = [(h, v["ips"]) for h, v in resolved.items() if v["in_scope"]]

        def _probe(item):
            try:
                return probe_host(client, *item)
            except OutOfScope:
                return {"host": item[0], "live": False}, []

        with ThreadPoolExecutor(max_workers=scope.concurrency) as ex:
            for info, fs in ex.map(_probe, todo):
                infos[info["host"]] = info
                findings += fs
        live = [h for h, i in infos.items() if i.get("live")]
        log("probe", {"live": len(live), "panels": sum(1 for i in infos.values() if i.get("login_panel"))})
    else:
        live = []
        log("probe", "skipped (passive profile)")

    # 3. Test -------------------------------------------------------------------------
    if opts.profile == "active":
        with ThreadPoolExecutor(max_workers=scope.concurrency) as ex:
            for fs in ex.map(lambda h: test_host(client, infos[h]), live):
                findings += fs
        log("test", {"hosts": len(live), "exposures": sum(1 for f in findings if f.kind == "exposed-file")})
    else:
        log("test", "skipped (use --profile active on a verified domain)")

    # 4. Enrich -----------------------------------------------------------------------
    intel = Intel(ws.root / "cache", audit, run_id, offline=opts.offline)
    kev = intel.kev()
    cves = sorted({c for f in findings for c in f.cves})
    epss = intel.epss(cves)
    feeds = intel.ip_feed(list(scope.intel.get("ip_feeds", [])))
    for f in findings:
        hits = [c for c in f.cves if c in kev]
        if hits:
            f.kev = True
            if f.severity in ("medium", "high"):
                f.severity = "critical" if "vulnerable version" in f.title else "high"
            f.detail += f" Listed in CISA KEV ({', '.join(hits)}, added {kev[hits[0]].get('dateAdded', '?')})."
        scores = [epss[c] for c in f.cves if c in epss]
        f.epss = max(scores) if scores else None
    for h, v in resolved.items():
        for ip in v["ips"]:
            for src in ip_hits(ip, feeds):
                tagged = [f for f in findings if f.host == h]
                if tagged:
                    for f in tagged:
                        f.intel.append(src)
                else:
                    findings.append(Finding(host=h, kind="intel", title=f"IP {ip} appears in threat-intel feed",
                                            severity="medium", intel=[src], owner=scope.owner_for(h),
                                            fix="Investigate traffic to/from this host; check for compromise."))
    fc_hits = 0
    fc = FalconCore.from_config(scope.falconcore, audit=audit, run_id=run_id)
    if fc and not opts.offline:
        ips = sorted({ip for v in resolved.values() for ip in v["ips"]
                      if not ipaddress.ip_address(ip).is_private and not ipaddress.ip_address(ip).is_loopback})
        try:
            hits = fc.lookup(ips=ips, domains=sorted(hosts), cves=cves)
        except FalconCoreError as e:
            hits = {}
            log("enrich", f"FalconCore: {e}")
        for h, v in hosts.items():
            for ind in [h, *v["ips"]]:
                for m in hits.get(ind, []):
                    fc_hits += 1
                    label = "FalconCore: " + ", ".join(m.get("actors") or m.get("campaigns") or [m.get("source", "intel")])
                    tagged = [f for f in findings if f.host == h]
                    if tagged:
                        for f in tagged:
                            f.intel.append(label)
                    else:
                        sev = "high" if (m.get("confidence") or 0) >= 70 else "medium"
                        findings.append(Finding(host=h, kind="intel", title=f"{ind} seen in recent campaign activity",
                                                severity=sev, intel=[label], owner=scope.owner_for(h),
                                                detail=f"last seen {m.get('last_seen', '?')}",
                                                fix="Investigate this host for compromise; review logs around last_seen."))
        for f in findings:
            for c in f.cves:
                for m in hits.get(c, []):
                    f.intel.append("FalconCore: exploited by " + ", ".join(m.get("actors") or ["unknown actors"]))
    prev_ids = {f["id"] for f in prev["findings"]} if prev else set()
    for f in findings:
        f.new = f.id not in prev_ids
        f.rank()
    findings.sort(key=lambda f: -f.score)
    log("enrich", {"cves": len(cves), "kev": sum(1 for f in findings if f.kev), "kev_source": intel.kev_source,
                   "epss": len(epss), "falconcore": fc_hits if fc else None})

    run = {
        "run_id": run_id, "domain": domain, "profile": opts.profile, "started_at": started,
        "finished_at": now(), "assets": sorted(hosts), "new_assets": new_assets, "skipped": skipped,
        "hosts": hosts, "probes": infos, "live": len(live), "requests": client.requests,
        "findings": [f.to_dict() for f in findings],
        "authorization": {"owner": scope.owner, "attested_at": scope.attested_at},
        "previous_run": prev["run_id"] if prev else None, "errors": inv["errors"],
    }

    # 5. Act ---------------------------------------------------------------------------
    run["routing"] = route(run, scope.notify, audit) if opts.notify else None
    log("act", run["routing"])

    # 6. Prove --------------------------------------------------------------------------
    audit.write("run.finish", run=run_id, requests=client.requests, findings=len(findings))
    ws.save_run(run)
    run["evidence"] = [str(p) for p in export(run, audit, ws.root / "evidence", list(opts.frameworks))]
    ws.save_run(run)
    log("prove", run["evidence"])
    return run
