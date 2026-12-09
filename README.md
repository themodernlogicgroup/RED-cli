# R.E.D · Recon, Exposure, Defense

Scope-enforced external attack-surface monitoring from [The Modern Logic Group](https://www.themodernlogicgroup.com/red).
R.E.D finds what you have exposed to the internet, ranks it by how likely it is to be exploited, routes it to the
right owner, and keeps an audit trail you can hand to your SOC 2 auditor.

![R.E.D terminal demo](https://raw.githubusercontent.com/themodernlogicgroup/RED-cli/main/docs/demo.gif)

[Watch the MP4](https://github.com/themodernlogicgroup/RED-cli/blob/main/docs/demo.mp4) · [asciinema cast](https://github.com/themodernlogicgroup/RED-cli/blob/main/docs/demo.cast)

```bash
pip install tmlg-red
red --version
```

Python 3.10+. One dependency (`rich`).

## Try it in 30 seconds (no real targets)

R.E.D ships with a practice lab: a fake company, `acme-lab.test`, served on `127.0.0.1` only.

```bash
mkdir red-lab && cd red-lab
red lab start &          # local practice target
red lab init             # writes red.toml for the lab
red scan acme-lab.test
red scan acme-lab.test --profile active --notify
red audit verify
```

## Scan your own domain

```bash
red init example.com --owner "Jane Doe <jane@example.com>" --i-am-authorized
red scan example.com                      # external profile (default)
red verify example.com                    # prove control via DNS TXT
red scan example.com --profile active     # unlocks exposure checks
```

## The pipeline

| Stage | What it does |
|---|---|
| **Discover** | Inventory from certificate transparency (crt.sh), DNS and seeds you declare. Out-of-scope names are listed, never contacted. |
| **Probe** | One light `GET /` per live in-scope host: services, tech fingerprint, TLS validity and expiry, security headers, login panels. |
| **Test** | Read-only exposure checks (`.git/config`, `.env`, AWS credentials, Spring actuator, server-status, phpinfo, `.DS_Store`). Signature-matched to avoid soft-404 noise. Verified domains only. |
| **Enrich** | Maps fingerprints to CVEs, flags CISA KEV entries, adds EPSS scores, IP blocklist feeds and **R.E.D Intel** (FalconCore threat actors and campaigns). |
| **Act** | Diff-based: only new assets and exposures alert. Exploitability-first ranking, owner routing, Slack, generic webhook and ticket webhook. |
| **Prove** | Hash-chained audit log of every request, plus per-run evidence mapped to SOC 2 (CC7.1, CC7.2, CC4.1) and GDPR Art. 32(1)(d). |

## Profiles

| Profile | Touches your hosts? | Requires |
|---|---|---|
| `passive` | No. CT logs and DNS only. | Attested scope |
| `external` (default) | One `GET /` per live host | Attested scope |
| `active` | About 8 read-only `GET`s per live host | Attested scope **and** DNS TXT verification |

## Responsible use, built in

- **Attested scope.** `red.toml` records who authorized testing and when. No scope file, no scan.
- **Hard scope guard.** Every outbound request to a target goes through one client that refuses hosts outside your
  declared domains or matching an `exclude` rule, before any packet is sent.
- **Proof of control for active tests.** `red verify` issues a token you publish at `_red-verify.<domain>` as a TXT record.
- **Polite by default.** Global rate limit (5 req/s), short timeouts, an identifying User-Agent, no fuzzing, no
  exploitation, no brute force.
- **Secrets stay secret.** Exposed-file evidence is redacted before it is saved or sent.
- **Tamper-evident audit log.** `.red/audit.jsonl` chains SHA-256 hashes, so `red audit verify` detects edits or deletions.

Only scan assets you own or have written permission to test.

## R.E.D Intel (FalconCore)

With a FalconCore News Pro key, R.E.D adds threat-actor context during scans (domains, public IPs and CVEs seen in
campaigns) and gives you actor and news lookups:

```bash
export FALCONCORE_API_KEY=fcn_live_...
red intel cve CVE-2024-3400
red intel actor apt28
red intel news --since 2026-12-01
```

Without a key, `red intel cve` still works with CISA KEV and EPSS.

## Configuration (`red.toml`)

```toml
[authorization]
owner = "Jane Doe <jane@example.com>"
attested_at = "2026-12-09T20:00:00Z"

[[targets]]
domain = "example.com"
exclude = ["vpn.example.com", "*.legacy.example.com"]
seeds = ["app.example.com"]

[settings]
rate_limit = 5
timeout = 8

[notify]
slack_webhook = "https://hooks.slack.com/services/..."
webhook = ""            # generic JSON
ticket_webhook = ""     # one POST per high/critical finding
min_severity = "medium"

[intel]
ip_feeds = []           # plain-text IP/CIDR lists

[owners]
"staging.*" = "@platform-team"
"vpn.*" = "@it-ops"
```

## Commands

| Command | Purpose |
|---|---|
| `red init <domain>` | Declare and attest a target |
| `red scope [--check host]` | Show scope or test a host |
| `red verify <domain>` | DNS TXT proof of control |
| `red scan <domain> [--profile] [--notify] [--json out.json] [--fail-on high]` | Run the pipeline |
| `red runs` / `red report [run]` | History and full findings |
| `red intel cve\|actor\|news` | Threat intel |
| `red audit [show\|verify]` | Audit log |
| `red evidence [run] --framework soc2 --framework gdpr` | Export compliance evidence |
| `red notify [run] [--all]` | Re-send findings |
| `red lab start\|init` | Local practice target |

`--fail-on high` exits non-zero for CI pipelines.

## Development

```bash
pip install -e '.[dev]'
pytest
```

Re-record the demo with `docs/demo.sh` (asciinema + [agg](https://github.com/asciinema/agg)).

## License

MIT © The Modern Logic Group
