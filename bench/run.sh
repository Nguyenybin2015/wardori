#!/usr/bin/env bash
# Clones the pinned repositories, scans them, and prints the summary.
# Usage: bench/run.sh [path to wardori]. Needs git, python3 and `wardori tools install`.
# Advisory databases change daily, so later runs find more.
set -euo pipefail
cd "$(dirname "$0")"
wardori=${1:-wardori}
tools=${WARDORI_HOME:-$HOME/.local/share/wardori}/tools
trivy=$(ls -d "$tools"/trivy-*/trivy | tail -1); osv=$(ls -d "$tools"/osv-scanner-*/osv-scanner | tail -1)
while read -r name repo tag; do
  src=src/$name out=out/$name; mkdir -p src "$out"
  [ -d "$src" ] || git -c core.hooksPath=/dev/null clone -q --depth 1 -b "$tag" "https://github.com/$repo" "$src"
  "$wardori" scan "$src" --untrusted --no-fail -f json -o "agent=$out/agent.json" > "$out/wardori.json"
  "$trivy" fs --quiet --scanners vuln,misconfig,secret --format json -o "$out/trivy.json" "$src"
  "$trivy" fs --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format json -o "$out/trivy-filtered.json" "$src"
  "$osv" scan source -r --no-ignore --format json --output-file "$out/osv.json" "$src" > /dev/null 2>&1 || [ $? -eq 1 ] # 1: found something
done < repos.txt
python3 summary.py
