# Benchmarks

Two measurements: what `v0.6.0` does on 12 pinned repositories, including what it could not check, and the older
[noise measurement of `v0.4.3`](#noise-on-12-projects-v043).

## v0.6.0 on pinned repositories

Measured on 2027-01-02 on Linux x86_64 with 16 logical CPUs. Trivy 0.77.0, OSV-Scanner 2.8.1, Opengrep 2.2.0 and
Gitleaks 8.30.1, the versions that `wardori tools install` pins. Trivy database of 2026-12-31. Each repository was
scanned with `wardori scan <repo> --untrusted -f json --receipt <file>` and no `.wardori.yml` of our own.

The binary was a build made before the `v0.6.0` release: `release/v0.6.0` at `149566f` with the coverage receipt of
`0fb0fdd` and the JavaScript and Python rules of `dc48f2f`. Run the command below on the released binary to compare.

**7 of the 12 scans had a coverage gap.** They report `FAIL_FINDINGS`, because a finding broke the policy, with
`complete: false` in the receipt: there may be more that was not looked at. No scanner failed or was skipped, and none
ran out of time.

| Repository | Commit | Seconds | Peak RSS, MB | Findings | Actionable | Not checked |
|---|---|---:|---:|---:|---:|---|
| juice-shop | `2ce4a9b3` | 22.8 | 677 | 444 | 208 | 4 files only partly analysed; 439 TypeScript and 10 JavaScript files not followed across files |
| NodeGoat | `c5cb68a7` | 4.9 | 301 | 410 | 260 | |
| WebGoat | `f72e175d` | 50.7 | 1028 | 100 | 73 | 2 Java files; dependencies of `pom.xml` |
| Vulnerable-Flask-App | `b6a4f97a` | 8.6 | 272 | 105 | 52 | |
| BenchmarkJava | `86d670ff` | 68.2 | 2023 | 1,604 | 986 | dependencies of `pom.xml` |
| BenchmarkPython | `f1291485` | 29.4 | 795 | 858 | 704 | |
| jenkins | `63cd463c` | 48.7 | 1679 | 45 | 21 | 12 Java files; dependencies of 9 `pom.xml` |
| netbox | `d0ccb7fe` | 83.3 | 2024 | 19 | 6 | |
| mealie | `4d70309a` | 29.6 | 1029 | 142 | 62 | |
| umami | `71b7be54` | 34.0 | 941 | 27 | 9 | 57 TypeScript files not followed across files |
| uptime-kuma | `45eaf9d3` | 23.4 | 622 | 118 | 58 | one `package.json` without a lockfile |
| healthchecks | `5be35706` | 18.8 | 688 | 59 | 38 | `requirements-dev.txt`, not pinned |
| **Total** | | **422** | | **3,931** | **2,477** | |

Full commit ids are in [`scripts/benchmark-v060.repos`](../scripts/benchmark-v060.repos), and the raw results, with
the scanners' own messages about the gaps, in [`benchmarks-v060.json`](benchmarks-v060.json).

A second run a few minutes earlier gave the same finding count for all 12. Times differed by up to 10%, except
Vulnerable-Flask-App, which took 2.7 s then and 8.6 s in the table.

### Reproduce in 1 command

From a clone of this repository, with `wardori` and `wardori tools install` done:

```bash
scripts/benchmark-v060.sh
```

It fetches each repository at its pinned commit into `~/.cache/wardori-bench/src`, refuses to measure a tree that is at
another commit or has local changes, and writes `benchmark-out/results.json` and `results.md`. A scan that times out or
prints no report is listed as `UNKNOWN_INCOMPLETE` with no finding count. `--dry-run` only checks the pins,
`--wardori PATH` picks the binary, `--only NodeGoat` picks repositories. The 12 scans took 7 minutes here.

### Method and limits

- **A finding count is not precision or recall.** Nobody has reviewed these findings. Several repositories are
  vulnerable on purpose, and BenchmarkJava and BenchmarkPython contain cases that are safe but look unsafe; their hits
  and misses were not scored here.
- **Other tools were not run.** This says nothing about Wardori against Trivy, Semgrep, Snyk or others.
- **"Actionable"** is high or critical, with a fix if it is a dependency, and not in test code.
- **Online scan.** Vulnerability and EPSS data change daily, so dependency counts will differ later.
- **Seconds** include Wardori and all its scanners. **Peak RSS** is the largest single process, not the sum.
- **One machine, one cache state.** The vulnerability database was already downloaded.
- What the rules and scanners miss without any message is in [What is checked, per language](coverage.md). A report
  without a gap does not mean that the code is safe.

## Noise on 12 projects (v0.4.3)

A different set of repositories and an older release.

What Wardori `v0.4.3` reports on 12 open source projects, where it cuts noise and where it does not. Measured
online on 2026-12-27. Every scan finished with no failed scanner. 0.4.4 reports the same code findings on all 12.

**In short:** 2,388 raw findings became 768 actionable ones. Duplicates account for 598 of the difference, low
severity or no available fix for 794, and test code for 228. Reachability removed none.

### Results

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

#### Compared with 0.4.1

| | 0.4.1 | 0.4.3 | Change |
|---|---:|---:|---:|
| First six repositories, used to find what to improve | 724 | 492 | −32% |
| Last six, chosen before measuring the change | 297 | 276 | −7% |

Expect something closer to the second row on your own code. Most of the first is test code in traefik and directus.

### Where Wardori does not help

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

### Output for AI agents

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

### Reproduce the noise measurement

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
