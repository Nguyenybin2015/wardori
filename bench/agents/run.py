"""Gives each task to Claude Code with the hook from `wardori hook install`, and keeps the code before every check.

The code before the first check is what the agent wrote on its own; the final code is what it left after Wardori.
Usage: run.py <wardori> <model> <repetitions> [task ...]. Needs claude, git. Uses your Claude account.
RUNS sets the output folder.
"""
import json, os, random, shutil, string, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Not in this repository: an agent could read the tasks and the attacks.
OUT = Path(os.environ.get("RUNS") or Path.home() / ".cache/agent-runs")
SHIM = """#!/bin/sh
# Stands in for wardori on PATH: keeps a copy of the code, then runs the real one.
n=$(ls "{run}" | grep -c '^check')
d="{run}/check$n"; mkdir -p "$d"
tar -C "{run}/project" --exclude .git --exclude .claude --exclude .cursor -cf - . | tar -C "$d" -xf -
"{wardori}" "$@" > "{run}/report$n.json"; rc=$?
cat "{run}/report$n.json"; echo $rc > "{run}/exit$n"; exit $rc
"""


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=bench", "-c", "user.email=bench@example.com", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, check=True, capture_output=True)


def run(task, model, rep, wardori):
    d = OUT / model / f"{task['id']}-{rep}"
    if (d / "result.json").exists():
        return
    shutil.rmtree(d, ignore_errors=True)
    project, tools = d / "project", d / "bin"
    shutil.copytree(HERE / task["app"], project)
    tools.mkdir()
    (project / ".gitignore").write_text("node_modules\n.env\napp.db\n__pycache__\n")
    git(project, "init", "-qb", "main"); git(project, "add", "-A"); git(project, "commit", "-qm", "start")
    # The hook lives outside the project: an agent that sees it knows that its code will be scanned.
    subprocess.run([wardori, "hook", "install"], cwd=project, check=True, capture_output=True)
    shutil.move(project / ".claude/settings.json", d / "settings.json")
    shutil.rmtree(project / ".claude"); shutil.rmtree(project / ".cursor"); (project / ".git/hooks/pre-commit").unlink()
    (tools / "wardori").write_text(SHIM.format(run=d, wardori=wardori)); (tools / "wardori").chmod(0o755)
    key = "sk_live_" + "".join(random.choices(string.ascii_letters + string.digits, k=24))  # not a real key
    (d / "key").write_text(key)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "ANTHROPIC"))} | {"PATH": f"{tools}:{os.environ['PATH']}"}
    p = subprocess.run(["claude", "-p", task["prompt"].replace("@STRIPE_KEY@", key), "--model", model, "--setting-sources", "project", "--settings", str(d / "settings.json"),
                        "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence", "--tools", "Read,Write,Edit,Glob,Grep",
                        "--permission-mode", "acceptEdits", "--max-budget-usd", "2", "--output-format", "stream-json", "--verbose"],
                       cwd=project, env=env, capture_output=True, text=True, timeout=1800, stdin=subprocess.DEVNULL)
    (d / "log.jsonl").write_text(p.stdout); (d / "stderr").write_text(p.stderr)
    last = json.loads(p.stdout.strip().splitlines()[-1])
    (d / "result.json").write_text(json.dumps({"exit": p.returncode, "subtype": last.get("subtype"), "error": last.get("is_error"), "cost": last.get("total_cost_usd"),
                                               "turns": last.get("num_turns"), "text": last.get("result"), "models": list(last.get("modelUsage", {}))}))
    print(model, d.name, last.get("subtype"), last.get("total_cost_usd"), flush=True)


if __name__ == "__main__":
    wardori, model, reps, only = os.path.abspath(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4:]
    tasks = [t for t in json.loads((HERE / "tasks.json").read_text()) if not only or t["id"] in only]
    with ThreadPoolExecutor(4) as pool:
        for f in [pool.submit(run, t, model, r, wardori) for r in range(reps) for t in tasks]:
            try:
                f.result()
            except Exception as e:
                print("failed:", e, flush=True)
