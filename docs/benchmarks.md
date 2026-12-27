# Benchmarks

What Wardori `v0.4.3` reports on 12 open source projects, where it cuts noise and where it does not. Measured
online on 2026-12-27. Every scan finished with no failed scanner. 0.4.4 reports the same code findings on all 12.

**In short:** 2,388 raw findings became 768 actionable ones. Duplicates account for 598 of the difference, low
severity or no available fix for 794, and test code for 228. Reachability removed none.

## Results

| Repository | Raw | Duplicates | Low or no fix | Test code | Actionable |
|---|---:|---:|---:|---:|---:|
| gitea v28.5.0 | 373 | 94 | 151 | 14 | 114 |
| traefik v3.8.3 | 740 | 38 | 230 | 153 | 319 |
| directus v12.8.0 | 110 | 23 | 35 | 39 | 13 |
| umami v3.5.1 | 89 | 43 | 13 | 0 | 33 |
| paperless-ngx v3.6.3 | 44 | 17 | 18 | 1 | 8 |
| netbox v4.7.8 | 53 | 5 | 43 | 0 | 5 |
| memos v0.31.0 | 254 | 116 | 91 | 1 | 46 |
| caddy v2.11.9 | 54 | 12 | 21 | 11 | 10 |
| documenso v2.23.1 | 113 | 34 | 34 | 6 | 39 |
| uptime-kuma 2.5.13 | 367 | 172 | 94 | 2 | 99 |
| mealie v3.33.0 | 128 | 44 | 39 | 1 | 44 |
| healthchecks v5.1 | 63 | 0 | 25 | 0 | 38 |
| **Total** | **2,388** | **598** | **794** | **228** | **768** |

"Raw" is what the scanners inside Wardori report together, so a vulnerability that both Trivy and OSV-Scanner find
counts twice. "Actionable" is high or critical, with a fix if it is a dependency, and not in test code. It does not
mean confirmed: these projects have not reviewed the findings.

The 768 are 297 vulnerable dependencies, 338 possible secrets, 105 code findings and 28 infrastructure findings.
Upgrading 98 packages fixes the 297 dependency findings.

### Compared with 0.4.1

| | 0.4.1 | 0.4.3 | Change |
|---|---:|---:|---:|
| First six repositories, used to find what to improve | 724 | 492 | −32% |
| Last six, chosen before measuring the change | 297 | 276 | −7% |

Expect something closer to the second row on your own code. Most of the first is test code in traefik and directus.

## Where Wardori does not help

- **Trivy filters dependencies as well.** `trivy fs --severity HIGH,CRITICAL --ignore-unfixed` leaves 179 dependency
  findings here. Wardori leaves 183 outside development dependencies, which Trivy skips by default. If you only need
  dependency alerts, that command is enough.
- **Reachability changed nothing.** No actionable finding was dropped because the code does not import it. A separate
  run of 0.4.1 with `--deep` on gitea found the same two called vulnerabilities as `govulncheck` and removed nothing.
- **Fake secrets are the largest group.** 267 of the 338 are in traefik, nearly all sample keys in test fixtures. They still
  fail the build, because a real key in a test is a real leak. Ignore them by path in `.wardori.yml`.
- **Code findings need a human.** We read 40 of the code and infrastructure findings from the first six repositories,
  picked at random, and found none that was clearly exploitable. gitea still has 53, mostly path traversal.
- **Four OSV-Scanner results are missing.** They are unpinned packages in traefik's `docs/requirements.txt`. Wardori
  warns about the unpinned file instead. Nothing that Trivy reported for dependencies is missing.

## Output for AI agents

`--format agent` came to 464 KB for the 12 repositories, against 7.2 MB for Wardori's own `--format json` (94% smaller).
Full JSON is the easy comparison: with 0.4.1 on the first six repositories, a filtered Trivy table was about 81,000
tokens and the agent output about 80,000. The agent output also covers code, secrets and infrastructure.

## The Claude Code hook

We gave Claude Haiku 5.5 and Sonnet 5.5 tasks that are easy to get wrong, then attacked the code before and after
Wardori's check.

| | 0.4.3, 16 tasks | 0.4.4, 10 unseen tasks |
|---|---:|---:|
| Runs | 160 | 100 |
| First version could be attacked | 19 | 29 |
| Final version could be attacked | 14 | 5 |
| Runs blocked | 35 | 38 |
| of those, false | 23 | 9 |
| Feature broken by the agent's fix | 2 | 1 |

In 0.4.4 the hook stopped all 29 vulnerable versions and the agents fixed 24. About a quarter of the blocks were false,
and each costs the agent one extra round. In earlier rounds it was about half, so expect it to vary with the task. The
tasks differ between the columns: on the same 100 programs, 0.4.3 misses 17 of the 29 and has 11 false blocks. A few
rules were still improved after this run.

These are small programs. On Directus, 0.4.4 no longer runs out of time and reports 16 more code findings than 0.4.3;
from a first reading most are false or harmless.
[Method, limits and scripts](https://github.com/Nguyenybin2015/wardori/tree/main/bench/agents).

## Reproduce

[`bench/`](https://github.com/Nguyenybin2015/wardori/tree/main/bench) has the pinned versions and the script. It took
12 minutes on an Apple silicon Mac.

```sh
git clone https://github.com/Nguyenybin2015/wardori.git
cd wardori
wardori tools install
bench/run.sh
```

Advisory databases change daily, so your dependency counts will be a little different. The script prints counts only,
because a code finding that a project has not reviewed should be reported to that project first.
