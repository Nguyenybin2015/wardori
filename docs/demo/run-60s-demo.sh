#!/usr/bin/env bash
# The 60-second demo, run for real. See docs/demo/README.md.
#
#   docs/demo/run-60s-demo.sh           all three beats
#   docs/demo/run-60s-demo.sh 2         one beat
#
# Needs Linux, `wardori tools install`, git, npm, python3, openssl and network.
# WARDORI=/path/to/wardori picks the binary. Each beat is held for DEMO_BEAT
# seconds (default 20, which makes the demo a minute long; 0 does not wait).
# The script stops as soon as Wardori answers with another exit code than shown.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
beats=${1:-all}
case $beats in all | 1 | 2 | 3) ;; *) echo "usage: $0 [1|2|3]" >&2; exit 2 ;; esac
slot=${DEMO_BEAT:-20}
wardori=$(command -v "${WARDORI:-wardori}") || { echo "demo: wardori not found; set WARDORI=/path/to/wardori" >&2; exit 2; }
wardori=$(cd "$(dirname "$wardori")" && pwd)/$(basename "$wardori")

die() { echo "demo: $*" >&2; exit 2; }
want() { case $beats in all | "$1") return 0 ;; *) return 1 ;; esac; }
for tool in git npm python3 openssl; do command -v "$tool" >/dev/null || die "$tool is not installed"; done
# An older release does not have every command that the demo shows.
want 1 && { "$wardori" admit --help >/dev/null 2>&1 || die "$wardori has no 'admit' command"; }
want 2 && { "$wardori" scan --help | grep -q -- --receipt || die "$wardori has no 'scan --receipt'"; }

work=$(mktemp -d)
forge=
cleanup() { [ -z "$forge" ] || kill "$forge" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
# Your git configuration, signing and hooks stay out of the demo.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=demo GIT_AUTHOR_EMAIL=demo@example.com GIT_COMMITTER_NAME=demo GIT_COMMITTER_EMAIL=demo@example.com

title() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
say() { printf '\033[2m# %s\033[0m\n' "$*"; }
# run EXPECTED_EXIT command... shows the command and checks its exit code.
run() {
  local want=$1 got=0 shown
  shift
  shown="$*"
  printf '\033[1m$ %s\033[0m\n' "${shown//"$wardori"/wardori}"
  "$@" || got=$?
  printf '\033[33mexit %s\033[0m\n' "$got"
  [ "$got" -eq "$want" ] || die "expected exit $want, got $got"
}

beat1() {
  title "1. A package that an AI agent made up is stopped before the install"
  say "Only the name goes to the registry. Nothing is installed."
  mkdir "$work/app" && cd "$work/app"
  local start end
  start=$(date +%s%N)
  run 1 "$wardori" admit --eco npm --no-cache react-codeshift-autofix-helper
  end=$(date +%s%N)
  say "answered in $(((end - start) / 1000000)) ms"
  run 1 "$wardori" admit --eco pypi --no-cache reqeusts
}

beat2() {
  title "2. A scanner is missing: the answer is 'unknown', not 'clean'"
  local tools=${WARDORI_HOME:-$HOME/.local/share/wardori}/tools dir
  ! command -v opengrep >/dev/null || die "opengrep is on PATH, so it cannot be left out"
  [ -d "$tools" ] || die "no scanners in $tools; run 'wardori tools install'"
  mkdir -p "$work/home/tools" "$work/lib" && cd "$work/lib"
  # The same scanners as yours, without the code scanner.
  for dir in "$tools"/*; do
    case $dir in */opengrep-*) ;; *) ln -s "$dir" "$work/home/tools/" ;; esac
  done
  printf 'def add(a, b):\n    return a + b\n' >app.py
  git init -q && git add . && git commit -qm init
  say "opengrep is taken away; the other scanners run and find nothing."
  WARDORI_HOME=$work/home run 2 "$wardori" scan . --receipt "$work/receipt.json"
  python3 -I -c '
import json, sys
s = json.load(open(sys.argv[1]))
p = s["predicate"]
print("receipt  ", s["_type"])
print("verdict  ", p["verdict"], " complete:", str(p["complete"]).lower())
for r in p["reasons"]:
    print("reason   ", r["code"] + ":", r["detail"])
' "$work/receipt.json"
}

beat3() {
  title "3. A fix counts only after relock, build, tests and a clean rescan"
  mkdir "$work/shop" "$work/forge" && cd "$work/shop"
  cat >package.json <<'EOF'
{"name":"shop","version":"1.0.0","private":true,"dependencies":{"minimist":"1.2.0"}}
EOF
  cat >index.js <<'EOF'
const parse = require('minimist')
module.exports = (argv) => parse(argv).name
EOF
  cat >index.test.js <<'EOF'
const test = require('node:test')
const assert = require('node:assert')
const name = require('./index.js')
test('reads --name', () => assert.strictEqual(name(['--name', 'ward']), 'ward'))
EOF
  cat >.wardori.yml <<'EOF'
version: 1
build_cmd: "node --check index.js"
test_cmd: "node --test"
EOF
  printf 'node_modules/\n' >.gitignore
  npm install --package-lock-only --ignore-scripts --no-audit --no-fund --loglevel=error >/dev/null

  # A forge on this machine only: no account, and no real pull request.
  local f=$work/forge port=
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
    -keyout "$f/key.pem" -out "$f/cert.pem" 2>/dev/null
  cat /etc/ssl/certs/ca-certificates.crt "$f/cert.pem" >"$f/ca.pem" 2>/dev/null || cp "$f/cert.pem" "$f/ca.pem"
  python3 -I "$here/local-forge.py" "$f/cert.pem" "$f/key.pem" "$f/port" "$f/body.md" &
  forge=$!
  for _ in $(seq 50); do [ -s "$f/port" ] && break; sleep 0.1; done
  port=$(cat "$f/port") || die "the local forge did not start"
  local origin=https://127.0.0.1:$port/demo/app.git
  git init -q --bare -b main "$f/origin.git"
  git init -q -b main && git config "url.$f/origin.git.insteadOf" "$origin"
  git remote add origin "$origin" && git add . && git commit -qm init && git push -q origin main

  say "minimist 1.2.0 has known flaws. The forge is a stand-in on 127.0.0.1."
  SSL_CERT_FILE=$f/ca.pem GITHUB_TOKEN=demo-token WARDORI_FORGE=github NO_PROXY=127.0.0.1 \
    run 0 "$wardori" fix . --pr --policy-ref HEAD
  grep -q '^## Remediation Evidence Block' "$f/body.md" || die "no Remediation Evidence Block in the description"
  say "What Wardori put into the pull request description (the JSON below it is left out):"
  sed -n '/^## Remediation Evidence Block/,/^```json/p' "$f/body.md" | sed '$d'
}

for n in 1 2 3; do
  want "$n" || continue
  SECONDS=0
  "beat$n"
  [ "$beats" != all ] || [ "$SECONDS" -ge "$slot" ] || sleep $((slot - SECONDS))
done
