#!/usr/bin/env bash
# Recorded with asciinema. Installs from a local wheel dir that mirrors PyPI.
export PIP_NO_INDEX=1 PIP_FIND_LINKS=/tmp/wheels PIP_DISABLE_PIP_VERSION_CHECK=1
export PS1='$ '
cd /tmp/demo-ws && rm -rf .venv red.toml .red
python3 -m venv .venv >/dev/null && source .venv/bin/activate
pkill -f "red lab start" 2>/dev/null
type_cmd() {
  printf '\033[1;32m$\033[0m '
  local s="$1"
  for ((i=0;i<${#s};i++)); do printf '%s' "${s:$i:1}"; sleep 0.035; done
  sleep 0.4; printf '\n'
}
comment() { printf '\033[2m# %s\033[0m\n' "$1"; sleep 0.9; }
run() { type_cmd "$1"; eval "$1"; sleep "${2:-1.6}"; }

comment "Install R.E.D from PyPI"
type_cmd "pip install tmlg-red"; pip install tmlg-red 2>&1 | grep "Successfully installed"; sleep 1.2
run "red --version" 1
comment "Spin up the built-in practice lab (127.0.0.1 only) and declare it in scope"
type_cmd "red lab start &"; (setsid red lab start >/dev/null 2>&1 &); sleep 0.6; printf '\033[32m●\033[0m lab running on http://127.0.0.1:8088 for *.acme-lab.test\n'; sleep 1
run "red lab init" 1.2
run "red scope" 2.5
comment "Scope is enforced: anything you have not declared is refused"
run "red scan google.com" 2.5
comment "External profile: passive inventory + one light request per live host"
run "red scan acme-lab.test" 4
comment "Active profile (verified domains only): read-only exposure checks, routed to Slack"
run "red scan acme-lab.test --profile active --notify" 5
comment "Every request is in a hash-chained audit log, with SOC 2 evidence per run"
run "red audit verify" 1.5
run "ls .red/evidence" 2.5
pkill -f "red lab start" 2>/dev/null
