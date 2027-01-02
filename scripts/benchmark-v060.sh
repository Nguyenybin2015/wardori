#!/usr/bin/env bash
# Scans pinned open source repositories with one wardori binary and records what
# was measured, including what could not be checked.
#
#   scripts/benchmark-v060.sh                  fetch what is missing, then scan
#   scripts/benchmark-v060.sh --dry-run        check the pins only, scan nothing
#
# Options: --wardori PATH (default: wardori), --corpus DIR, --out DIR,
# --manifest FILE, --only name,name, --timeout SECONDS per target (default 900),
# --no-fetch. Needs Linux or macOS, git, python3 and `wardori tools install`.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
exec python3 -I - "$here" "$@" <<'PY'
import argparse, hashlib, json, os, platform, shutil, signal, subprocess, sys, tempfile, threading, time
from collections import Counter
from datetime import datetime, timezone

here = sys.argv.pop(1)
cache = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
p = argparse.ArgumentParser(prog="benchmark-v060.sh")
p.add_argument("--wardori", default="wardori")
p.add_argument("--corpus", default=os.path.join(cache, "wardori-bench", "src"))
p.add_argument("--manifest", default=os.path.join(here, "benchmark-v060.repos"))
p.add_argument("--out", default="benchmark-out")
p.add_argument("--only")
p.add_argument("--timeout", type=int, default=900)
p.add_argument("--no-fetch", action="store_true")
p.add_argument("--dry-run", action="store_true")
a = p.parse_args()


def die(msg):
    sys.exit("benchmark: " + msg)


def git(path, *args):
    r = subprocess.run(["git", "-C", path, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args],
                       capture_output=True, text=True)
    if r.returncode:
        die(f"git {args[0]} in {path}: {r.stderr.strip()}")
    return r.stdout.strip()


targets = [line.split() for line in open(a.manifest) if line.strip() and not line.startswith("#")]
if a.only:
    wanted = a.only.split(",")
    unknown = set(wanted) - {t[0] for t in targets}
    if unknown:
        die("not in the manifest: " + ", ".join(sorted(unknown)))
    targets = [t for t in targets if t[0] in wanted]

# Every target must be exactly the pinned commit before anything is measured.
for name, repo, sha in targets:
    path = os.path.join(a.corpus, name)
    if not os.path.isdir(os.path.join(path, ".git")):
        if a.no_fetch or a.dry_run:
            die(f"{name} is not in {a.corpus}")
        print(f"fetching {name} at {sha[:12]}", file=sys.stderr)
        os.makedirs(path, exist_ok=True)
        git(path, "init", "-q")
        git(path, "fetch", "-q", "--depth", "1", f"https://github.com/{repo}.git", sha)
        git(path, "checkout", "-q", "FETCH_HEAD")
    head = git(path, "rev-parse", "HEAD")
    if head != sha:
        die(f"{name} is at {head}, not at the pinned {sha}")
    if git(path, "status", "--porcelain"):
        die(f"{name} has local changes, so it is not the pinned tree")
    print(f"pinned  {name:22} {sha}", file=sys.stderr)

wardori = shutil.which(a.wardori) or die(f"{a.wardori} not found")
wardori = os.path.abspath(wardori)


def ask(*args):
    return subprocess.run([wardori, *args], capture_output=True, text=True).stdout.strip()


has_receipt = "--receipt" in ask("scan", "--help")
with open(wardori, "rb") as f:
    digest = hashlib.sha256(f.read()).hexdigest()
try:
    with open(os.path.join(os.environ.get("TRIVY_CACHE_DIR") or os.path.join(cache, "trivy"), "db", "metadata.json")) as f:
        trivy_db = json.load(f).get("UpdatedAt")
except (OSError, ValueError):
    trivy_db = None
meta = {
    "date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "host": f"{platform.system()} {platform.release()} {platform.machine()}, {os.cpu_count()} logical CPUs",
    "wardori": ask("--version"), "wardori_sha256": digest, "coverage_receipt": has_receipt,
    "scanners": ask("tools", "list").replace(os.path.expanduser("~"), "~").splitlines(), "trivy_db_updated_at": trivy_db,
    "timeout_seconds": a.timeout, "command": "wardori scan <repo> --untrusted -f json" + (" --receipt <file>" if has_receipt else ""),
}
print(meta["wardori"], file=sys.stderr)
if a.dry_run:
    print(f"dry run: {len(targets)} targets are at their pinned commits; nothing was scanned")
    sys.exit(0)

os.makedirs(a.out, exist_ok=True)


def scan(name, sha):
    row = {"name": name, "commit": sha, "exit": None, "seconds": None, "peak_rss_mb": None, "findings": None, "actionable": None,
           "kinds": {}, "verdict": "UNKNOWN_INCOMPLETE", "complete": False, "failed_scanners": [],
           "skipped_scanners": [], "partial_scanners": [], "reasons": [], "gap_details": {}, "load_before": os.getloadavg()[0]}
    with tempfile.TemporaryDirectory() as tmp:
        report, receipt = os.path.join(tmp, "report.json"), os.path.join(tmp, "receipt.json")
        cmd = [wardori, "scan", os.path.join(a.corpus, name), "--untrusted", "-f", "json"]
        if has_receipt:
            cmd += ["--receipt", receipt]
        timed_out = threading.Event()
        with open(report, "wb") as out, open(os.path.join(a.out, name + ".log"), "wb") as log:
            start = time.monotonic()
            proc = subprocess.Popen(cmd, stdout=out, stderr=log, start_new_session=True)

            def stop():
                timed_out.set()
                os.killpg(proc.pid, signal.SIGKILL)

            timer = threading.Timer(a.timeout, stop)
            timer.start()
            _, status, usage = os.wait4(proc.pid, 0)
            row["seconds"] = round(time.monotonic() - start, 1)
            timer.cancel()
        proc.returncode = row["exit"] = os.waitstatus_to_exitcode(status)
        row["load_after"] = os.getloadavg()[0]
        # ru_maxrss is KiB on Linux and bytes on macOS. It is the largest single process, not the sum.
        row["peak_rss_mb"] = round(usage.ru_maxrss / (1024 if platform.system() == "Linux" else 1 << 20))
        if timed_out.is_set():
            row["reasons"] = ["TIMEOUT"]
            return row
        try:
            with open(report) as f:
                r = json.load(f)
            findings, scanners = r["findings"] or [], r["scanners"]
        except (OSError, ValueError, KeyError, TypeError):
            row["reasons"] = ["NO_REPORT"]
            return row
        row["findings"] = len(findings)
        row["actionable"] = (r.get("noiseSummary") or {}).get("actionable")
        # May name files of the scanned project: read before publishing.
        row["gap_details"] = {s["name"]: s["error"][:2000] for s in scanners if s.get("error")}
        row["kinds"] = dict(sorted(Counter(f["kind"] for f in findings).items()))
        row["failed_scanners"] = [s["name"] for s in scanners if s["status"] not in ("ok", "skipped")]
        row["skipped_scanners"] = [s["name"] for s in scanners if s["status"] == "skipped"]
        row["partial_scanners"] = [s["name"] for s in scanners if s["status"] == "ok" and s.get("error")]
        gaps = row["failed_scanners"] or row["partial_scanners"] or row["exit"] not in (0, 1)
        if not has_receipt:
            # An old binary cannot say that coverage was complete, so this never does.
            row["verdict"] = "UNKNOWN_INCOMPLETE" if gaps else "NOT_AVAILABLE"
            row["complete"] = None if not gaps else False
            return row
        try:
            with open(receipt) as f:
                pred = json.load(f)["predicate"]
            row["verdict"] = pred["verdict"]
            row["complete"] = pred.get("complete", pred["verdict"] == "PASS")
            row["reasons"] = [x["code"] for x in pred.get("reasons") or []]
        except (OSError, ValueError, KeyError):
            row["reasons"] = ["NO_RECEIPT"]
    return row


rows = []
for name, _, sha in targets:
    print(f"scanning {name}", file=sys.stderr)
    rows.append(scan(name, sha))

with open(os.path.join(a.out, "results.json"), "w") as f:
    json.dump({**meta, "targets": rows}, f, indent=2)

unknown = sum(r["verdict"] == "UNKNOWN_INCOMPLETE" for r in rows)
hidden = sum(r["verdict"] == "FAIL_FINDINGS" and not r["complete"] for r in rows)
dash = lambda v: "-" if v in (None, [], {}) else v
cell = lambda v: dash(", ".join(v))
lines = [f"{meta['wardori']}, {meta['date']}, {meta['host']}", "",
         f"{unknown} of {len(rows)} targets are UNKNOWN_INCOMPLETE; {hidden} more are FAIL_FINDINGS with a coverage gap.", "",
         "| Repository | Commit | Seconds | Peak RSS MB | Findings | Actionable | Exit | Verdict | Failed | Skipped | Partial | Reasons |",
         "|---|---|---:|---:|---:|---:|---:|---|---|---|---|---|"]
for r in rows:
    lines.append(f"| {r['name']} | `{r['commit'][:12]}` | {r['seconds']} | {r['peak_rss_mb']} | {'-' if r['findings'] is None else r['findings']} | {'-' if r['actionable'] is None else r['actionable']} | {r['exit']} | {r['verdict']} | "
                 f"{cell(r['failed_scanners'])} | {cell(r['skipped_scanners'])} | {cell(r['partial_scanners'])} | {cell(sorted(set(r['reasons'])))} |")
with open(os.path.join(a.out, "results.md"), "w") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
