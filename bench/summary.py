"""Summarises out/. Prints counts only: unreported code findings must not name files."""
import json, re
from collections import Counter

HIGH = {"high", "critical"}
norm = lambda n: re.sub(r"[-_.]+", "-", n.lower())
key = lambda n, v, i: (norm(n), v.lstrip("v"), i)


def trivy(path):
    return [v for r in json.load(open(path)).get("Results") or [] for v in r.get("Vulnerabilities") or []]


rows = []
for line in open("repos.txt"):
    name = line.split()[0]
    w = json.load(open(f"out/{name}/wardori.json"))
    n, fs = Counter(w["noiseSummary"]), w["findings"]
    sca = [f for f in fs if f["kind"] == "sca"]
    have = {key(f["package"]["name"], f["package"]["version"], i) for f in sca for i in [f["ruleId"], *f.get("aliases", [])]}
    t = trivy(f"out/{name}/trivy.json")
    osv = [(p["package"], set(g["ids"]) | set(g.get("aliases") or [])) for r in json.load(open(f"out/{name}/osv.json"))["results"] for p in r["packages"] for g in p.get("groups", [])]
    fix = [f for f in sca if f["severity"] in HIGH and f["package"].get("fixedVersion") and f["reachability"] not in ("not_imported", "not_called")]
    other = [f for f in fs if f["kind"] != "sca" and f["severity"] in HIGH and not f.get("test")]
    rows.append((name, {
        "raw": n["raw"], "duplicates": n["deduplicated"], "unreachable": n["unreachable"], "low/no fix": n["lowRiskNoFix"], "test code": n["test"], "actionable": n["actionable"],
        "act. deps": len(fix), "upgrades": len({(f["package"]["name"], f["package"]["version"]) for f in fix}),
        "trivy filtered": len(trivy(f"out/{name}/trivy-filtered.json")), "act. deps nondev": sum(not f["package"].get("dev") for f in fix),
        "act. secrets": sum(f["kind"] == "secret" for f in other), "act. code": sum(f["kind"] == "code" for f in other), "act. infra": sum(f["kind"] == "iac" for f in other),
        "trivy missed": sum(key(v["PkgName"], v["InstalledVersion"], v["VulnerabilityID"]) not in have for v in t),
        "osv missed": sum(not any(key(p["name"], p["version"], i) in have for i in ids) for p, ids in osv),
        "raw KB": sum(len(open(f"out/{name}/{f}.json").read()) for f in ("trivy", "osv")) // 1000, "agent KB": len(open(f"out/{name}/agent.json").read()) // 1000,
    }))
cols = list(rows[0][1])
rows.append(("total", {c: sum(r[c] for _, r in rows) for c in cols}))
print("| | " + " | ".join(n for n, _ in rows) + " |\n|---|" + "---:|" * len(rows))
for c in cols:
    print(f"| {c} | " + " | ".join(str(r[c]) for _, r in rows) + " |")
