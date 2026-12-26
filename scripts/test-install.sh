#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0

ok() {
  pass=$((pass + 1))
  printf '[PASS] %s\n' "$1"
}

bad() {
  fail=$((fail + 1))
  printf '[FAIL] %s: %s\n' "$1" "$2"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# --- V23: install.sh rejects invalid WARDORI_VERSION before calling curl ---
v23_bin="$tmp/v23-bin"
mkdir -p "$v23_bin"
cat >"$v23_bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$CURL_LOG"
exit 99
EOF
chmod +x "$v23_bin/curl"

bad_versions=(
  '../../../../other/repo/releases/download/v1'
  'v0.1.0 extra'
  'v0.1.0/evil'
  'v0.1.0?a=1'
  'v0.1.0..1'
  '0.1.0'
)

idx=0
for ver in "${bad_versions[@]}"; do
  idx=$((idx + 1))
  case_dir="$tmp/v23-$idx"
  mkdir -p "$case_dir/tmp" "$case_dir/bin"
  curl_log="$case_dir/curl.log"
  : >"$curl_log"
  rc=0
  out=$(env \
    PATH="$v23_bin:$PATH" \
    WARDORI_VERSION="$ver" \
    WARDORI_BIN="$case_dir/bin" \
    TMPDIR="$case_dir/tmp" \
    CURL_LOG="$curl_log" \
    dash "$repo_root/install.sh" 2>&1) || rc=$?
  if [ "$rc" -eq 0 ]; then
    bad "V23 reject '$ver'" "expected non-zero exit, got 0 (out=$out)"
  elif [ -s "$curl_log" ]; then
    bad "V23 reject '$ver'" "curl was invoked: $(tr '\n' ' ' <"$curl_log")"
  else
    ok "V23 reject '$ver'"
  fi
done

# --- F30: install.sh HTTPS-only curl flags, unique temp file, dash trap cleanup ---
case $(uname -s) in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) bad "F30 platform" "unsupported OS $(uname -s)"; os=linux ;;
esac
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) bad "F30 arch" "unsupported arch $(uname -m)"; arch=amd64 ;;
esac

fixture="$tmp/fixture"
fixture_src="$fixture/src"
mkdir -p "$fixture_src"
cat >"$fixture_src/wardori" <<'EOF'
#!/bin/sh
case "${1:-}" in
  tools) [ "${2:-}" = "install" ] && exit 0 ;;
  --version) echo "wardori 0.1.0-test"; exit 0 ;;
esac
exit 0
EOF
chmod +x "$fixture_src/wardori"
tarball="wardori_${os}_${arch}.tar.gz"
tar -czf "$fixture/$tarball" -C "$fixture_src" wardori
good_sum=$(sha256_file "$fixture/$tarball")
printf '%s  %s\n' "$good_sum" "$tarball" >"$fixture/checksums.txt"

f30_bin="$tmp/f30-bin"
mkdir -p "$f30_bin"
cat >"$f30_bin/curl" <<'EOF'
#!/bin/sh
{
  printf 'CALL\n'
  for arg in "$@"; do
    printf 'ARG:%s\n' "$arg"
  done
} >>"$CURL_ARGS"
if [ "${FAKE_CURL_FAIL:-0}" = "1" ]; then
  exit 22
fi
out=""
prev=""
last=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then
    out="$arg"
  fi
  prev="$arg"
  last="$arg"
done
case "$last" in
  *checksums.txt)
    if [ "${FAKE_BAD_SUM:-0}" = "1" ]; then
      printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$TARBALL_NAME" >"$out"
    else
      cp "$FIXTURE_DIR/checksums.txt" "$out"
    fi
    ;;
  *)
    cp "$FIXTURE_DIR/$TARBALL_NAME" "$out"
    ;;
esac
EOF
chmod +x "$f30_bin/curl"

check_curl_flags() {
  python3 - "$1" <<'PY'
import sys

calls = []
cur = None
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for line in f:
        line = line.rstrip("\n")
        if line == "CALL":
            if cur is not None:
                calls.append(cur)
            cur = []
        elif line.startswith("ARG:") and cur is not None:
            cur.append(line[4:])
if cur is not None:
    calls.append(cur)
if not calls:
    print("no curl calls recorded")
    sys.exit(1)
for i, args in enumerate(calls, 1):
    has_proto = any(args[j] == "--proto" and j + 1 < len(args) and args[j + 1] == "=https" for j in range(len(args)))
    has_tls = "--tlsv1.2" in args
    if not has_proto or not has_tls:
        print(f"call {i} missing HTTPS flags (proto={has_proto}, tlsv1.2={has_tls}): {args}")
        sys.exit(1)
PY
}

run_f30_success() {
  local label="$1"
  local use_version="$2"
  local version="$3"
  local case_dir="$tmp/f30-$label"
  local canary="$case_dir/canary"
  mkdir -p "$case_dir/tmp" "$case_dir/bin"
  printf 'untouched' >"$canary"
  ln -s "$canary" "$case_dir/bin/.wardori.new"
  local curl_args="$case_dir/curl.args"
  : >"$curl_args"

  local rc=0
  local out=""
  if [ "$use_version" = "1" ]; then
    out=$(env \
      PATH="$f30_bin:$PATH" \
      WARDORI_VERSION="$version" \
      WARDORI_BIN="$case_dir/bin" \
      TMPDIR="$case_dir/tmp" \
      CURL_ARGS="$curl_args" \
      FIXTURE_DIR="$fixture" \
      TARBALL_NAME="$tarball" \
      dash "$repo_root/install.sh" 2>&1) || rc=$?
  else
    out=$(env -u WARDORI_VERSION \
      PATH="$f30_bin:$PATH" \
      WARDORI_BIN="$case_dir/bin" \
      TMPDIR="$case_dir/tmp" \
      CURL_ARGS="$curl_args" \
      FIXTURE_DIR="$fixture" \
      TARBALL_NAME="$tarball" \
      dash "$repo_root/install.sh" 2>&1) || rc=$?
  fi

  local errs=()
  [ "$rc" -eq 0 ] || errs+=("exit=$rc out=$out")
  local flag_err=""
  if ! flag_err=$(check_curl_flags "$curl_args" 2>&1); then
    errs+=("$flag_err")
  fi
  local canary_content
  canary_content=$(cat "$canary")
  [ "$canary_content" = "untouched" ] || errs+=("canary modified to '$canary_content'")
  if [ ! -x "$case_dir/bin/wardori" ] || ! "$case_dir/bin/wardori" --version >/dev/null 2>&1; then
    errs+=("installed wardori binary missing or failed --version")
  fi
  local tmp_left
  tmp_left=$(find "$case_dir/tmp" -mindepth 1)
  [ -z "$tmp_left" ] || errs+=("TMPDIR not empty: $tmp_left")
  local dot_left
  dot_left=$(find "$case_dir/bin" -maxdepth 1 -name '.wardori.*' ! -name '.wardori.new')
  [ -z "$dot_left" ] || errs+=("leftover temp files in WARDORI_BIN: $dot_left")

  if [ "${#errs[@]}" -eq 0 ]; then
    ok "F30 install.sh $label"
  else
    bad "F30 install.sh $label" "$(IFS='; '; echo "${errs[*]}")"
  fi
}

run_f30_success "v0.1.0" 1 "v0.1.0"
run_f30_success "v1.2.3-rc.1" 1 "v1.2.3-rc.1"
run_f30_success "unset" 0 ""

run_f30_failure() {
  local label="$1"
  local extra_env="$2"
  local case_dir="$tmp/f30-fail-$label"
  mkdir -p "$case_dir/tmp" "$case_dir/bin"
  local curl_args="$case_dir/curl.args"
  : >"$curl_args"
  local rc=0
  env \
    PATH="$f30_bin:$PATH" \
    WARDORI_VERSION="v0.1.0" \
    WARDORI_BIN="$case_dir/bin" \
    TMPDIR="$case_dir/tmp" \
    CURL_ARGS="$curl_args" \
    FIXTURE_DIR="$fixture" \
    TARBALL_NAME="$tarball" \
    "$extra_env" \
    dash "$repo_root/install.sh" >/dev/null 2>&1 || rc=$?

  local errs=()
  [ "$rc" -ne 0 ] || errs+=("expected non-zero exit, got 0")
  local flag_err=""
  if ! flag_err=$(check_curl_flags "$curl_args" 2>&1); then
    errs+=("$flag_err")
  fi
  local tmp_left
  tmp_left=$(find "$case_dir/tmp" -mindepth 1)
  [ -z "$tmp_left" ] || errs+=("TMPDIR not empty: $tmp_left")
  local dot_left
  dot_left=$(find "$case_dir/bin" -maxdepth 1 -name '.wardori.*')
  [ -z "$dot_left" ] || errs+=("leftover temp files in WARDORI_BIN: $dot_left")

  if [ "${#errs[@]}" -eq 0 ]; then
    ok "F30 install.sh cleanup on $label"
  else
    bad "F30 install.sh cleanup on $label" "$(IFS='; '; echo "${errs[*]}")"
  fi
}

run_f30_failure "download-fail" "FAKE_CURL_FAIL=1"
run_f30_failure "bad-checksum" "FAKE_BAD_SUM=1"

# --- V22 / F10 / F16 / F30: action.yml ---
action_yml="$repo_root/action.yml"
if grep -qF "hashFiles(format('{0}/internal/tools/manifest.json', github.action_path))" "$action_yml"; then
  bad "F16 action.yml cache key" "still uses broken hashFiles(format('{0}/internal/tools/manifest.json', github.action_path))"
else
  ok "F16 action.yml cache key"
fi

extract_step_run() {
  python3 - "$action_yml" "$1" <<'PY'
import re
import sys

path, target_id = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    lines = f.read().splitlines()

in_steps = False
steps_indent = None
item_indent = None
steps = []
cur = None

for line in lines:
    stripped = line.lstrip(" ")
    indent = len(line) - len(stripped)
    if not in_steps:
        if stripped == "steps:":
            in_steps = True
            steps_indent = indent
        continue
    if stripped and indent <= steps_indent:
        break
    if stripped.startswith("- "):
        if item_indent is None:
            item_indent = indent
        if indent == item_indent:
            cur = [line]
            steps.append(cur)
            continue
    if cur is not None:
        cur.append(line)

def unquote(val):
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    return val

for step in steps:
    found = False
    for i, line in enumerate(step):
        text = line.lstrip(" ")
        if i == 0 and text.startswith("- "):
            text = text[2:].lstrip(" ")
        m = re.match(r"^id:\s*(.+?)\s*$", text)
        if m and unquote(m.group(1)) == target_id:
            found = True
            break
    if not found:
        continue
    for i, line in enumerate(step):
        text = line.lstrip(" ")
        indent = len(line) - len(text)
        if i == 0 and text.startswith("- "):
            run_indent = indent
            text = text[2:].lstrip(" ")
        else:
            run_indent = indent
        if re.match(r"^run:\s*\|[-+]?\s*$", text):
            block = []
            for bline in step[i + 1 :]:
                if bline.strip() == "":
                    block.append("")
                    continue
                bindent = len(bline) - len(bline.lstrip(" "))
                if bindent <= run_indent:
                    break
                block.append(bline)
            non_empty = [len(b) - len(b.lstrip(" ")) for b in block if b.strip() != ""]
            cut = min(non_empty) if non_empty else 0
            print("\n".join(b[cut:] if len(b) >= cut else "" for b in block))
            sys.exit(0)
    print(f"step id={target_id!r} found but has no block 'run: |'", file=sys.stderr)
    sys.exit(2)

print(f"step id={target_id!r} not found in action.yml", file=sys.stderr)
sys.exit(3)
PY
}

manifest_script="$tmp/step-manifest.sh"
if extract_step_run manifest >"$manifest_script" 2>"$tmp/manifest-extract.err"; then
  gh_out="$tmp/manifest.out"
  : >"$gh_out"
  rc=0
  out=$(env GITHUB_ACTION_PATH="$repo_root" GITHUB_OUTPUT="$gh_out" bash -eo pipefail "$manifest_script" 2>&1) || rc=$?
  want_hash=$(sha256_file "$repo_root/internal/tools/manifest.json")
  got_hash=$(awk -F= '$1 == "hash" { print $2 }' "$gh_out")
  if [ "$rc" -ne 0 ]; then
    bad "F16 action.yml manifest step" "exit=$rc out=$out"
  elif ! [[ "$got_hash" =~ ^[0-9a-f]{64}$ ]]; then
    bad "F16 action.yml manifest step" "output hash invalid or missing: '$got_hash'"
  elif [ "$got_hash" != "$want_hash" ]; then
    bad "F16 action.yml manifest step" "hash=$got_hash, want $want_hash"
  else
    ok "F16 action.yml manifest step"
  fi
else
  bad "F16 action.yml manifest step" "$(cat "$tmp/manifest-extract.err")"
fi

scan_script="$tmp/step-scan.sh"
if ! extract_step_run scan >"$scan_script" 2>"$tmp/scan-extract.err"; then
  bad "V22 action.yml scan step" "$(cat "$tmp/scan-extract.err")"
else
  run_scan_case() {
    local label="$1"
    local token="$2"
    local fake_exit="$3"
    local write_sarif="$4"
    local want_exit="$5"
    local want_push="$6"
    local want_sarif="$7"

    local case_dir="$tmp/scan-$label"
    local runner="$case_dir/runner"
    mkdir -p "$runner" "$case_dir/repo"
    local argv_log="$case_dir/argv.log"
    local gh_out="$case_dir/gh.out"
    local gh_summary="$case_dir/gh.summary"
    : >"$argv_log"
    : >"$gh_out"
    : >"$gh_summary"

    cat >"$runner/wardori" <<'EOF'
#!/bin/sh
for arg in "$@"; do
  printf '%s\n' "$arg" >>"$ARGV_LOG"
done
if [ "${FAKE_WRITE_SARIF:-0}" = "1" ]; then
  printf '{}' >"$RUNNER_TEMP/wardori-report.sarif"
fi
exit "${FAKE_SCAN_EXIT:-0}"
EOF
    chmod +x "$runner/wardori"

    local rc=0
    local out=""
    out=$(env \
      RUNNER_TEMP="$runner" \
      GITHUB_OUTPUT="$gh_out" \
      GITHUB_STEP_SUMMARY="$gh_summary" \
      ARGV_LOG="$argv_log" \
      FAKE_SCAN_EXIT="$fake_exit" \
      FAKE_WRITE_SARIF="$write_sarif" \
      SCAN_PATH="$case_dir/repo" \
      FAIL_ON="" \
      COMMENT="false" \
      WARDORI_ENV="" \
      PROJECT="" \
      WARDORI_URL="https://wardori.example" \
      WARDORI_TOKEN="$token" \
      GITHUB_TOKEN="" \
      PR="" \
      BASE_SHA="" \
      STRICT="false" \
      REPO="https://github.com/o/r" \
      bash -eo pipefail "$scan_script" 2>&1) || rc=$?

    local errs=()
    [ "$rc" -eq "$want_exit" ] || errs+=("exit=$rc want=$want_exit out=$out")

    local has_push=0
    if grep -qxF -- '--push' "$argv_log"; then
      has_push=1
    fi
    if [ "$want_push" = "1" ] && [ "$has_push" -ne 1 ]; then
      errs+=("missing --push in argv: $(tr '\n' ' ' <"$argv_log")")
    elif [ "$want_push" = "0" ] && [ "$has_push" -ne 0 ]; then
      errs+=("unexpected --push in argv: $(tr '\n' ' ' <"$argv_log")")
    fi

    if [ "$want_sarif" = "1" ]; then
      grep -qxF "sarif=$runner/wardori-report.sarif" "$gh_out" || errs+=("missing sarif output in $(tr '\n' ' ' <"$gh_out")")
    else
      if grep -q '^sarif=' "$gh_out"; then
        errs+=("unexpected sarif output: $(cat "$gh_out")")
      fi
    fi

    if [ "${#errs[@]}" -eq 0 ]; then
      ok "V22/F10/F30 action.yml scan $label"
    else
      bad "V22/F10/F30 action.yml scan $label" "$(IFS='; '; echo "${errs[*]}")"
    fi
  }

  run_scan_case "fork-no-token" "" 0 1 0 0 1
  run_scan_case "push-with-token" "wdr_test" 0 1 0 1 1
  run_scan_case "early-fail-no-sarif" "" 2 0 2 0 0
fi

# --- F30: scripts/release.sh, Makefile, .github/workflows/ci.yml ---
rel_dir="$tmp/release-repo"
rel_bin="$tmp/release-bin"
mkdir -p "$rel_dir" "$rel_bin"
tar -C "$repo_root" --exclude='./.git' --exclude='./web/node_modules' --exclude='./dist' -cf - . | tar -C "$rel_dir" -xf -
rm -f "$rel_dir/internal/server/dist/index.html"
cat >"$rel_bin/go" <<'EOF'
#!/bin/sh
echo "stub go should not run" >&2
exit 97
EOF
chmod +x "$rel_bin/go"

rel_rc=0
rel_err=$(env PATH="$rel_bin:$PATH" bash "$rel_dir/scripts/release.sh" v0.1.0 2>&1 >/dev/null) || rel_rc=$?
rel_errs=()
[ "$rel_rc" -ne 0 ] || rel_errs+=("expected non-zero exit, got 0")
if ! printf '%s' "$rel_err" | grep -qE 'index\.html|make web'; then
  rel_errs+=("stderr missing 'index.html' or 'make web': $rel_err")
fi
if [ -e "$rel_dir/dist" ]; then
  rel_errs+=("dist/ was created despite missing index.html")
fi
if [ "${#rel_errs[@]}" -eq 0 ]; then
  ok "F30 scripts/release.sh rejects missing index.html"
else
  bad "F30 scripts/release.sh rejects missing index.html" "$(IFS='; '; echo "${rel_errs[*]}")"
fi

web_recipe=$(awk '/^web:/{flag=1; next} flag && /^\t/{print; next} flag{exit}' "$repo_root/Makefile")
if printf '%s\n' "$web_recipe" | grep -qF 'npm ci --ignore-scripts'; then
  ok "F30 Makefile web uses npm ci --ignore-scripts"
else
  bad "F30 Makefile web uses npm ci --ignore-scripts" "recipe was: ${web_recipe:-<empty>}"
fi

ci_yml="$repo_root/.github/workflows/ci.yml"
ci_errs=()
if grep -qF 'govulncheck@latest' "$ci_yml"; then
  ci_errs+=("still uses govulncheck@latest")
fi
if ! grep -qF 'govulncheck@v' "$ci_yml"; then
  ci_errs+=("missing pinned govulncheck@v...")
fi
if [ "${#ci_errs[@]}" -eq 0 ]; then
  ok "F30 ci.yml pins govulncheck"
else
  bad "F30 ci.yml pins govulncheck" "$(IFS='; '; echo "${ci_errs[*]}")"
fi

printf '\nSummary: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
