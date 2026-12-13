"""`red` command-line interface."""
from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .audit import AuditLog, now
from .evidence import export
from .falconcore import FalconCore, FalconCoreError
from .intel import Intel, dns_txt
from .notify import route
from .scan import PROFILES, NotVerified, ScanOptions, run_scan
from .scope import DEFAULT_SCOPE_FILE, OutOfScope, ScopeError, load_scope, render_scope_file
from .workspace import Workspace

console = Console(highlight=False)
err = Console(stderr=True, highlight=False)

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan",
             "info": "dim"}
BANNER = "[bold red]R.E.D[/] [dim]· Recon, Exposure, Defense · v{}[/]".format(__version__)


def stage(name: str, msg: str) -> None:
    console.print(f"[bold red]\\[{name}][/]{' ' * (9 - len(name))}{msg}")


# ---------------------------------------------------------------------------- init
def cmd_init(a) -> int:
    path = Path(a.scope or DEFAULT_SCOPE_FILE)
    if path.exists() and not a.force:
        err.print(f"[red]{path} already exists[/] (use --force to overwrite)")
        return 1
    domain = a.domain.lower().strip().rstrip(".")
    console.print(BANNER)
    console.print(f"\nYou are declaring [bold]{domain}[/] (and its subdomains) as in scope.")
    console.print("R.E.D will only contact hosts under this domain, at a polite rate, and log every request.")
    if not a.i_am_authorized:
        if not sys.stdin.isatty():
            err.print("[red]refusing:[/] pass --i-am-authorized to confirm you own or may test this domain")
            return 2
        ans = console.input("Do you own this domain or have written authorization to test it? [y/N] ")
        if ans.strip().lower() not in ("y", "yes"):
            err.print("[red]aborted[/]: no authorization, no scope.")
            return 2
    owner = a.owner or console.input("Your name and email (recorded in the scope file): ") if sys.stdin.isatty() else a.owner
    if not owner:
        err.print("[red]--owner is required[/]")
        return 2
    path.write_text(render_scope_file(domain, owner, a.org or domain, now()))
    console.print(f"[green]✓[/] wrote {path}  [dim](edit excludes, owners and webhooks there)[/]")
    console.print(f"Next: [bold]red scan {domain}[/]   ·   for active tests: [bold]red verify {domain}[/]")
    return 0


# ---------------------------------------------------------------------------- scope
def cmd_scope(a) -> int:
    scope = load_scope(a.scope)
    ws = Workspace.for_scope(scope)
    if a.check:
        t = scope.target_for(a.check)
        ok = scope.in_scope(a.check)
        console.print(f"{a.check}: " + ("[green]IN SCOPE[/] (target " + t.domain + ")" if ok else
                                         "[red]OUT OF SCOPE[/]" + (" (excluded)" if t else "")))
        return 0 if ok else 1
    console.print(BANNER)
    console.print(f"scope file  {scope.path}")
    console.print(f"authorized  {scope.owner}  [dim]attested {scope.attested_at}[/]")
    verified = ws.verified()
    tab = Table(box=None, padding=(0, 2))
    for col in ("target", "verified", "excludes", "seeds"):
        tab.add_column(col, style="bold" if col == "target" else None)
    for t in scope.targets:
        v = "lab (loopback)" if t.lab else (f"[green]yes[/] ({verified[t.domain]['method']})" if t.domain in verified
                                            else "[yellow]no[/]")
        tab.add_row(t.domain, v, ", ".join(t.exclude) or "-", str(len(t.seeds)))
    console.print(tab)
    console.print(f"[dim]rate limit {scope.rate_limit}/s · timeout {scope.timeout}s · audit log {ws.audit_path}[/]")
    return 0


# ---------------------------------------------------------------------------- verify
def cmd_verify(a) -> int:
    scope = load_scope(a.scope)
    domain = a.domain.lower().rstrip(".")
    t = scope.get_target(domain)
    ws = Workspace.for_scope(scope)
    audit = AuditLog(ws.audit_path)
    if t.lab:
        console.print(f"[green]✓[/] {domain} is a lab target (loopback only); no verification needed")
        return 0
    token = ws.tokens().get(domain) or secrets.token_urlsafe(18)
    ws.save_token(domain, token)
    name, value = f"_red-verify.{domain}", f"red-verify={token}"
    try:
        records = dns_txt(name, audit)
    except Exception as e:
        err.print(f"[yellow]could not query DNS-over-HTTPS ({type(e).__name__}); try again later[/]")
        records = []
    if value in records:
        ws.mark_verified(domain, "dns-txt", now())
        audit.write("verify", domain=domain, method="dns-txt", ok=True)
        console.print(f"[green]✓ verified[/] {domain} via DNS TXT. Active profile is now available.")
        return 0
    audit.write("verify", domain=domain, method="dns-txt", ok=False)
    console.print(f"To prove you control [bold]{domain}[/], add this DNS record, then run [bold]red verify {domain}[/] again:\n")
    console.print(f"  [bold]TXT[/]  {name}  \"{value}\"\n")
    return 1


# ---------------------------------------------------------------------------- scan
def cmd_scan(a) -> int:
    scope = load_scope(a.scope)
    console.print(BANNER)
    console.print(f"[dim]$ target {a.domain} · profile {a.profile} · authorized by {scope.owner}[/]")

    def log(name, info):
        if isinstance(info, str):
            stage(name, f"[dim]{info}[/]")
        elif name == "discover":
            new = "baseline (first run)" if info["first_run"] else f"[bold]{info['new']} new[/] since last run"
            stage(name, f"{info['subdomains']} subdomains · {info['resolved']} resolve · {new}")
            for h in info["skipped"]:
                stage("scope", f"[dim]{h} is out of scope; listed, never touched[/]")
        elif name == "probe":
            stage(name, f"{info['live']} live hosts · {info['panels']} login panel(s)")
        elif name == "test":
            stage(name, f"{info['hosts']} hosts checked · {info['exposures']} exposure(s)")
        elif name == "enrich":
            extra = f" · FalconCore {info['falconcore']} hit(s)" if info.get("falconcore") is not None else ""
            stage(name, f"{info['cves']} CVE(s) · {info['kev']} on CISA KEV [dim]({info['kev_source']})[/]"
                        f"{' · EPSS ' + str(info['epss']) if info['epss'] else ''}{extra}")
        elif name == "act":
            if info is None:
                stage(name, "[dim]routing off (add --notify)[/]")
            else:
                stage(name, f"{info['routed']} finding(s) routed · slack {'✓' if info['slack'] else '-'} · "
                            f"webhook {'✓' if info['webhook'] else '-'} · tickets {info['tickets']}")
        elif name == "prove":
            stage(name, f"audit logged · evidence {Path(info[0]).name} [dim](SOC 2 CC7.1)[/]")

    opts = ScanOptions(profile=a.profile, notify=a.notify, offline=a.offline, use_ct=not a.no_ct,
                       frameworks=tuple(a.framework))
    try:
        run = run_scan(scope, a.domain, opts, log)
    except NotVerified as e:
        err.print(f"[red]blocked:[/] {e}")
        return 3
    print_findings(run, a.limit, a.min_severity)
    if a.json:
        Path(a.json).write_text(json.dumps(run, indent=2))
        console.print(f"[dim]json written to {a.json}[/]")
    worst = max((f["severity"] for f in run["findings"]), key=["info", "low", "medium", "high", "critical"].index,
                default="info")
    return 4 if a.fail_on and ["info", "low", "medium", "high", "critical"].index(worst) >= \
        ["info", "low", "medium", "high", "critical"].index(a.fail_on) else 0


ORDER = ["info", "low", "medium", "high", "critical"]


def print_findings(run: dict, limit: int = 15, min_sev: str = "medium") -> None:
    allf = run["findings"]
    fs = [f for f in allf if ORDER.index(f["severity"]) >= ORDER.index(min_sev)]
    hidden = len(allf) - len(fs)
    console.print()
    if not allf:
        console.print("[green]no findings[/]")
        return
    for f in fs[:limit]:
        sev = f["severity"].upper()
        tags = []
        if f["kev"]:
            tags.append("[bold red]KEV[/]")
        if f.get("epss"):
            tags.append(f"EPSS {f['epss']:.2f}")
        for i in f.get("intel", [])[:1]:
            tags.append(f"[magenta]{i}[/]")
        if f["new"] and run.get("previous_run"):
            tags.append("[bold]NEW[/]")
        cves = f" ({', '.join(f['cves'])})" if f["cves"] else ""
        owner = f" [dim]→ {f['owner']}[/]" if f.get("owner") else ""
        console.print(f"[{SEV_STYLE[f['severity']]}] {sev:<8} [/] [bold]{f['host']}[/]  {f['title']}{cves}"
                      f"{'  ' + ' '.join(tags) if tags else ''}{owner}")
        if f["evidence"] and f["kind"] == "exposed-file":
            ev = " | ".join(l.strip() for l in f["evidence"].splitlines() if l.strip())
            console.print(f"           [dim]{escape(ev[:96])}[/]")
    if len(fs) > limit:
        hidden += len(fs) - limit
    if hidden:
        console.print(f"[dim]+ {hidden} lower-severity finding(s): red report {run['run_id']}[/]")
    console.print(f"\n[dim]run {run['run_id']} · {run['requests']} requests to in-scope hosts · all logged[/]")


# ---------------------------------------------------------------------------- runs/report
def cmd_runs(a) -> int:
    ws = Workspace.for_scope(load_scope(a.scope))
    tab = Table(box=None, padding=(0, 2))
    for c in ("run", "domain", "profile", "assets", "live", "findings", "started"):
        tab.add_column(c)
    for r in ws.runs(a.domain)[-a.limit:]:
        tab.add_row(r["run_id"], r["domain"], r["profile"], str(len(r["assets"])), str(r["live"]),
                    str(len(r["findings"])), r["started_at"])
    console.print(tab)
    return 0


def cmd_report(a) -> int:
    ws = Workspace.for_scope(load_scope(a.scope))
    run = ws.get_run(a.run) if a.run else (ws.runs()[-1] if ws.runs() else None)
    if not run:
        err.print("[red]no such run[/]")
        return 1
    if a.format == "json":
        print(json.dumps(run, indent=2))
    else:
        console.print(f"[bold]{run['domain']}[/] · {run['run_id']} · {run['profile']}")
        print_findings(run, limit=10_000, min_sev=a.min_severity)
    return 0


# ---------------------------------------------------------------------------- intel
def _falconcore(scope_path) -> FalconCore | None:
    try:
        cfg = load_scope(scope_path).falconcore
    except ScopeError:
        cfg = {}
    return FalconCore.from_config(cfg)


def cmd_intel(a) -> int:
    if a.what == "cve":
        try:
            ws = Workspace.for_scope(load_scope(a.scope))
            cache = ws.root / "cache"
        except ScopeError:
            cache = Path.home() / ".cache" / "tmlg-red"
            cache.mkdir(parents=True, exist_ok=True)
        intel = Intel(cache, offline=a.offline)
        kev = intel.kev()
        epss = intel.epss(a.values)
        fc = _falconcore(a.scope)
        for c in a.values:
            c = c.upper()
            k = kev.get(c)
            line = f"[bold]{c}[/]  " + (f"[bold red]CISA KEV[/] since {k.get('dateAdded')} · {k.get('vulnerabilityName')}"
                                         if k else "[dim]not on KEV[/]")
            if c in epss:
                line += f" · EPSS {epss[c]:.3f}"
            console.print(line)
            if fc:
                try:
                    for actor in fc.actors(cve=c, max_pages=1)[:5]:
                        console.print(f"   [magenta]actor[/] {actor.get('name')} ({actor.get('country') or actor.get('sponsor') or '?'})")
                except FalconCoreError as e:
                    console.print(f"   [dim]{e}[/]")
        console.print(f"[dim]KEV source: {intel.kev_source}[/]")
        return 0
    fc = _falconcore(a.scope)
    if fc is None:
        err.print("[yellow]R.E.D Intel needs a FalconCore News API key (Pro plan).[/] "
                  "Set FALCONCORE_API_KEY=fcn_live_... and retry.")
        return 2
    try:
        if a.what == "actor":
            q = " ".join(a.values) or None
            one = _get_actor(fc, q) if q and " " not in q else None  # ids and aliases, e.g. apt28, sofacy
            rows = [one] if one else fc.actors(q=q)
            for r in rows[:a.limit]:
                aka = ", ".join((r.get("aliases") or [])[:4])
                console.print(f"[bold]{r.get('name')}[/] [dim]{r.get('id')}[/]  {r.get('country') or r.get('sponsor') or ''}  "
                              f"{r.get('motivation') or ''} {r.get('mitre_id') or ''}")
                if aka:
                    console.print(f"   aka {aka}")
                if r.get("cves"):
                    console.print(f"   CVEs: {', '.join(r['cves'][:8])}")
                if r.get("ttps"):
                    console.print(f"   TTPs: {', '.join(r['ttps'][:8])}")
        elif a.what == "news":
            for n in fc.news(since=a.since, limit=a.limit, cve=a.cve, actor=a.actor):
                url = n.get("url") or ""
                link = url if url.startswith(("http://", "https://")) else (n.get("source") or "")
                console.print(f"[dim]{(n.get('published_at') or '')[:10]}[/] {n.get('title')}  [dim]{link}[/]")
    except FalconCoreError as e:
        err.print(f"[red]{e}[/]")
        return 2
    return 0


def _get_actor(fc: FalconCore, actor_id: str) -> dict | None:
    try:
        return fc.actor(actor_id.lower())
    except FalconCoreError as e:
        if "404" in str(e) or "not found" in str(e).lower():
            return None
        raise


# ---------------------------------------------------------------------------- audit/evidence/notify
def cmd_audit(a) -> int:
    ws = Workspace.for_scope(load_scope(a.scope))
    log = AuditLog(ws.audit_path)
    if a.action == "verify":
        ok, n, msg = log.verify()
        console.print(("[green]✓[/] " if ok else "[red]✗[/] ") + f"audit log {msg} · {n} entries · {ws.audit_path}")
        return 0 if ok else 1
    for e in log.entries()[-a.limit:]:
        what = e.get("url") or e.get("domain") or e.get("channel") or ""
        console.print(f"[dim]{e['ts']}[/] {e['action']:<10} {e.get('status', '') or '':<4} {what}")
    return 0


def cmd_evidence(a) -> int:
    ws = Workspace.for_scope(load_scope(a.scope))
    run = ws.get_run(a.run) if a.run else (ws.runs()[-1] if ws.runs() else None)
    if not run:
        err.print("[red]no runs yet[/]")
        return 1
    paths = export(run, AuditLog(ws.audit_path), Path(a.out) if a.out else ws.root / "evidence", a.framework)
    for p in paths:
        console.print(f"[green]✓[/] {p}")
    return 0


def cmd_notify(a) -> int:
    scope = load_scope(a.scope)
    ws = Workspace.for_scope(scope)
    run = ws.get_run(a.run) if a.run else (ws.runs()[-1] if ws.runs() else None)
    if not run:
        err.print("[red]no runs yet[/]")
        return 1
    if not (scope.notify.get("slack_webhook") or scope.notify.get("webhook") or scope.notify.get("ticket_webhook")):
        err.print("[yellow]no webhooks configured in [notify][/]")
        return 2
    res = route(run, scope.notify, AuditLog(ws.audit_path), only_new=not a.all)
    console.print(res)
    return 0


# ---------------------------------------------------------------------------- lab
def cmd_lab(a) -> int:
    from . import lab
    if a.action == "init":
        path = Path(a.scope or DEFAULT_SCOPE_FILE)
        if path.exists() and not a.force:
            err.print(f"[red]{path} already exists[/] (use --force)")
            return 1
        text = render_scope_file(lab.DOMAIN, "Lab User <lab@acme-lab.test>", "Acme Lab", now(), lab=True,
                                 seeds=[h for h in lab.HOSTS if h != lab.DOMAIN], pins=lab.pins(a.port),
                                 owners=lab.OWNERS)
        text = text.replace("exclude = []", "exclude = " + json.dumps(lab.EXCLUDE), 1)
        text = text.replace('slack_webhook = ""', f'slack_webhook = "http://127.0.0.1:{a.port}/_lab/slack"', 1)
        path.write_text(text)
        console.print(f"[green]✓[/] wrote {path} for lab target [bold]{lab.DOMAIN}[/] (pinned to 127.0.0.1:{a.port})")
        return 0
    srv = lab.make_server(a.port)
    console.print(f"[green]●[/] lab running on http://127.0.0.1:{a.port} for *.{lab.DOMAIN} (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


# ---------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="red", description="R.E.D: Recon, Exposure, Defense. Scope-enforced "
                                "external attack-surface monitoring for assets you own.")
    p.add_argument("--version", action="version", version=f"red {__version__} (tmlg-red)")
    p.add_argument("--scope", help="path to red.toml (default: search upward from cwd)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="declare a domain you own and create red.toml")
    s.add_argument("domain")
    s.add_argument("--owner", help='who authorizes testing, e.g. "Jane Doe <jane@acme.com>"')
    s.add_argument("--org")
    s.add_argument("--i-am-authorized", action="store_true", help="confirm you own or may test the domain")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("scope", help="show the scope, or --check a host")
    s.add_argument("--check", metavar="HOST")
    s.set_defaults(fn=cmd_scope)

    s = sub.add_parser("verify", help="prove domain control via DNS TXT (needed for --profile active)")
    s.add_argument("domain")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("scan", help="run the pipeline against a declared target")
    s.add_argument("domain")
    s.add_argument("--profile", choices=list(PROFILES), default="external",
                   help="; ".join(f"{k}: {v}" for k, v in PROFILES.items()))
    s.add_argument("--notify", action="store_true", help="route new findings to configured webhooks")
    s.add_argument("--offline", action="store_true", help="no third-party intel calls (CT, KEV, EPSS)")
    s.add_argument("--no-ct", action="store_true", help="skip certificate transparency lookup")
    s.add_argument("--framework", action="append", choices=["soc2", "gdpr"], default=None)
    s.add_argument("--json", metavar="PATH", help="write the full run as JSON")
    s.add_argument("--limit", type=int, default=15)
    s.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"], default="medium",
                   help="lowest severity to print (all are saved)")
    s.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="exit 4 at or above severity (CI)")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("runs", help="list previous runs")
    s.add_argument("domain", nargs="?")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_runs)

    s = sub.add_parser("report", help="show a run's findings")
    s.add_argument("run", nargs="?")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"], default="info")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("intel", help="R.E.D Intel: cve lookups, threat actors and news (FalconCore)")
    s.add_argument("what", choices=["cve", "actor", "news"])
    s.add_argument("values", nargs="*")
    s.add_argument("--since")
    s.add_argument("--cve")
    s.add_argument("--actor")
    s.add_argument("--limit", type=int, default=10)
    s.add_argument("--offline", action="store_true")
    s.set_defaults(fn=cmd_intel)

    s = sub.add_parser("audit", help="show or verify the tamper-evident audit log")
    s.add_argument("action", choices=["show", "verify"], nargs="?", default="show")
    s.add_argument("--limit", type=int, default=25)
    s.set_defaults(fn=cmd_audit)

    s = sub.add_parser("evidence", help="export SOC 2 / GDPR evidence for a run")
    s.add_argument("run", nargs="?")
    s.add_argument("--framework", action="append", choices=["soc2", "gdpr"], default=None)
    s.add_argument("--out")
    s.set_defaults(fn=cmd_evidence)

    s = sub.add_parser("notify", help="re-send a run's findings to configured webhooks")
    s.add_argument("run", nargs="?")
    s.add_argument("--all", action="store_true", help="include findings that are not new")
    s.set_defaults(fn=cmd_notify)

    s = sub.add_parser("lab", help="local practice target (127.0.0.1 only)")
    s.add_argument("action", choices=["start", "init"])
    s.add_argument("--port", type=int, default=8088)
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_lab)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    for attr in ("framework",):
        if hasattr(a, attr) and getattr(a, attr) is None:
            setattr(a, attr, ["soc2"])
    try:
        return a.fn(a)
    except OutOfScope as e:
        err.print(f"[bold red]refused (out of scope):[/] {e}")
        return 3
    except ScopeError as e:
        err.print(f"[red]scope error:[/] {e}")
        return 2
    except KeyboardInterrupt:
        return 130
