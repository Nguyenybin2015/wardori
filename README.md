<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" alt="Wardori" width="270">
</picture>

[![Release](https://img.shields.io/github/v/release/Nguyenybin2015/wardori)](https://github.com/Nguyenybin2015/wardori/releases)
[![CI](https://github.com/Nguyenybin2015/wardori/actions/workflows/ci.yml/badge.svg)](https://github.com/Nguyenybin2015/wardori/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/github/license/Nguyenybin2015/wardori)](LICENSE)

**A repo-owned mechanical brake, with an audit trail, for AI coding agents.**

Apache-2.0, one Go binary that runs open source scanners, on your machine or in any CI. Free, no account, and your
source code is sent to no vendor. No language model decides a verdict.

[60-second demo](#60-second-demo) | [Install](#install) | [Compare](#how-it-compares) | [Honest limits](#honest-limits-and-reproducibility) | [Documentation](https://nguyenybin2015.github.io/wardori/docs/) | [AI coding agents](docs/ai-agents.md) | [Self-hosting](docs/self-hosting.md)

</div>

First, what it is not: a proof that your code is safe. It misses things, and it finds them only with rules and public
vulnerability data. What it tries to do is say what it could not check. [Where it still stays silent](docs/coverage.md)
is written down too.

## 60-second demo

![Animation: Wardori blocks a made-up package, refuses to pass an incomplete scan and verifies a fix](docs/demo/wardori-60s.gif)

```text
$ wardori admit --eco npm react-codeshift-autofix-helper     # a name an agent could invent
BLOCK    react-codeshift-autofix-helper  0.90   not_found
exit 1

$ wardori scan . --receipt receipt.json                      # the code scanner is missing
No findings reported, but the scan is incomplete. Do not read this as a pass.
verdict   UNKNOWN_INCOMPLETE  complete: false
exit 2

$ wardori fix . --pr --policy-ref HEAD                       # relock, build, test, rescan, then publish
## Remediation Evidence Block
- **Status:** `VERIFIED`
- **Tests:** `node --test` — exit `0` (`1` discovered, `1` passed, `0` failed)
```

Shortened output of [`docs/demo/run-60s-demo.sh`](docs/demo/run-60s-demo.sh), which runs all three for real; the fix
goes to a stand-in forge on your own machine. [`docs/demo/wardori-60s.tape`](docs/demo/wardori-60s.tape) records it with
VHS. See [what the demo needs and what is staged](docs/demo/README.md). All three beats have run with the published
`v0.6.0` release binary ([details](docs/demo/README.md#which-build-the-beats-were-checked-on)). The animation above is
a separate promo, not a recording of the script.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh   # binary and scanners
wardori tools install                    # scanners, pinned versions, SHA-256 checked (the installer runs this)
wardori doctor                           # are the scanners and the hook what they should be?
wardori hook install --claude-code       # in your project
```

On Windows: `irm https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.ps1 | iex`. Update with
`wardori update`. To build from source, run `make install` (Go 1.27 and Node 22).

The Claude Code hook checks before `git commit` and `git push`, and when the agent stops. It does not see package
installs: for those, agents call the MCP tool `wardori_admit`, or run `wardori admit`. A hook can be removed by whoever
can edit the repository, so keep the same check in CI.

> `wardori admit`, coverage receipts, `wardori doctor` and verified fix pull requests are new in `v0.6.0`. Earlier
> releases do not have them.

## How it compares

Vendor prices and limits are from their own pages on 2027-01-02. They change, and differ by region and billing period.

| | Price | Free tier | Worth knowing |
|---|---|---|---|
| **Wardori** | Free, Apache-2.0 | Everything; you pay for your own machine | No IDE plugin, DAST, cloud posture or private research feed |
| [Snyk](https://snyk.io/plans/) | Team from $25/month, up to 10 developers | 100 Snyk Code tests a month | Hosted, needs an account; has IDE plugins, Agent Fix and its own vulnerability research |
| [Aikido](https://www.aikido.dev/pricing) | Basic 300 and Pro 600 a month, in the currency of your region | 2 users, 10 repositories, rescan every 3 days | Hosted platform with cloud posture and DAST; on-premises scanning from Pro |
| [Semgrep](https://semgrep.dev/pricing) | Per contributor and month: Code $30, Supply Chain $30, Secrets $15 | Up to 10 contributors | Semgrep's own rules have [their own licence](https://docs.semgrep.dev/licensing), for internal business use |
| [GitHub](https://github.com/security/plans) | Per active committer and month: Code Security $30, Secret Protection $19 | Not compared here | Built into pull requests; [AI detections are advisory](https://docs.github.com/en/code-security/concepts/code-scanning/ai-powered-security-detections) and cannot block a merge |
| Do it yourself: Trivy, OSV-Scanner, Opengrep, Gitleaks | Free | Everything | Four reports to merge; a check before installs, coverage receipts and verified fixes are yours to write |

Longer comparisons: [vs Snyk](docs/vs-snyk.md), [vs Aikido](docs/vs-aikido.md), [vs DefectDojo](docs/vs-defectdojo.md).
If you need what is in the last column and not in Wardori, use that tool.

## Honest limits and reproducibility

- **Code analysis is not whole-program analysis, and not sound.** Of the 156 rules, 82 are taint rules and the other 74
  match the shape of the code where it stands. Taint rules do not stop at one function (intra-procedural): they follow
  calls between functions in one file and, in a scan of the whole project, across the files that the engine can link
  (inter-procedural, as far as its call graph goes). Across files, count on ES-module and Python imports only. CommonJS
  `require` with destructuring is not followed, a file that is absent from the engine's call graph gets no cross-file
  analysis, and neither does a `wardori verify` of a few changed files.
- **Some limits are Tier-B:** known gaps, documented and still open, in the best-effort syntactic patterns that decide
  whether a value was checked. Such a guard is judged by its shape, not by what it does at run time. In JavaScript and
  TypeScript these miss findings:
  - dynamic lookup before a request: a URL reassigned after the check (`nv48`), a check whose result is ignored
    (`nv49`), a host name read another way (`nv50`);
  - aliasing: `const p = u.pathname; res.redirect(p)` is not reported (`nv15`);
  - control flow: not every path between the check and the use is followed, for example a `let` reassigned inside a
    closure.

  The full list per language, with these labels, is in [docs/coverage.md](docs/coverage.md).
- **On 12 pinned repositories, 7 scans had a coverage gap** (files not analysed, dependencies without a lockfile):
  [docs/benchmarks.md](docs/benchmarks.md). Reproduce with one command: `scripts/benchmark-v060.sh`.
- A partly checked scan exits `2` only with `--strict` or `--receipt`; without them only a failed scanner does.
  With `--receipt`, a policy violation stays exit `1` and the receipt records the gap.
- A receipt is an unsigned [in-toto](https://in-toto.io) statement. `wardori receipt verify` shows that it belongs to
  these files, not who wrote it.
- `wardori admit` judges a package by its name and registry facts. It does not read the package's code.

![Overview](docs/screenshots/overview.png)

## Capabilities (`v0.6.0`)

| Area | What Wardori does |
|---|---|
| Vulnerable dependencies (SCA) | Trivy + OSV-Scanner, deduplicated across CVE and GHSA aliases |
| Code analysis (SAST) | Opengrep with 156 original rules (JS/TS, Python, Go, Java, PHP, Ruby, C#) |
| Container images | Trivy, optional Grype (`wardori container <image>`) |
| Infrastructure as Code | Trivy, optional Checkov (Terraform, Kubernetes, Dockerfile) |
| Secrets | Gitleaks — values are always redacted in every output format |
| Licences & SBOM | Trivy licence inventory + allow/deny policy; CycloneDX and SPDX SBOMs via Syft |
| Explainable priority (0–1000) | Point-by-point score from CVSS, EPSS, CISA KEV, fix availability, and reachability (Go call graph; JS/TS and Python imports) |
| Fail-closed CI | `exit 0` clean, `exit 1` policy violated, `exit 2` scanner crash or incomplete coverage (`--strict`, `--receipt`), base-branch `--policy-ref`, `fail_on_reachable_only` |
| AI Agent Loop | 8 local read-only stdio MCP tools (`wardori mcp`, including `wardori_admit` and `wardori_verify`), token-efficient `--format agent`, `wardori verify`, and `wardori hook install` |
| Self-verifying Auto-Fix | Fail-closed upgrades for `npm`, `pnpm`, `yarn` (v1 & Berry), Go modules, `requirements.txt`, `pyproject.toml`, `poetry`, and `uv` — plus `--verify` / `verify_cmd` automatic rollback on test failure; `--pr` publishes only after build, tests and a clean rescan |
| Minimal governance dashboard | Zero-DB `wardori serve --local` in memory, or Docker Compose + PostgreSQL with OIDC SSO, per-project/env RBAC, audit logs, and MTTR / 30-day trends |
| Supply-chain hygiene | Signed multi-arch GHCR images (Cosign + SLSA provenance), SHA-256-pinned scanner downloads, and `wardori update` |

## Command line

```bash
wardori init                             # starter .wardori.yml policy
wardori scan .                           # ranked findings, fail-closed exit codes
wardori scan . --format agent            # compact, token-efficient output for AI coding agents
wardori scan . -o html=report.html       # standalone browser report, no server needed
wardori serve --local                    # interactive local dashboard in RAM, no Postgres needed
wardori scan . --only secret             # leaked passwords and keys only, fast
wardori scan . --only secret --with gitleaks-history   # also in earlier commits
wardori container alpine:latest          # container image scan
wardori sbom . -o sbom.json              # CycloneDX / SPDX SBOM
wardori fix .                            # show upgrade plan (touches nothing)
wardori fix . --apply --verify           # keep upgrades only if verify_cmd passes with them
wardori verify                           # fail-closed verification of git-changed files
wardori admit --eco npm left-pad         # check a package before it is installed
wardori scan . --receipt receipt.json    # record what was and was not checked
wardori fix . --pr                       # verified fix pull request; needs build_cmd and test_cmd
wardori hook install                     # git, Claude Code and Cursor hooks
```

`scan` exits with `0` when clean, `1` when the policy is violated, and `2` when a scanner failed, so a crashed scanner never passes as clean. Anything that could not be checked — such as a `package.json` without a lockfile — is emitted as a `WARNING` in every report; `--strict` turns those warnings into exit code `2`.

Other useful flags: `-o sarif=out.sarif`, `--baseline old.json` (fail only on new findings), `--only sca,code,iac,secret,license`, `--deep` (Go call graph via `govulncheck`), `--with checkov`, `--untrusted`, `--policy-ref <sha>`, `--offline` (after `wardori tools update-db .`).

## AI coding agents

Wardori ships a pure-stdlib local MCP server over stdio (`wardori mcp`) with **8 read-only tools** (`wardori_admit`, `wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_tools_status`), a compact `--format agent` renderer, `wardori hook install` for automatic agent loops, and the bundled [`skills/wardori-security-scan/SKILL.md`](skills/wardori-security-scan/SKILL.md). Works with Claude Code, Cursor, Codex, and Gemini CLI with no account, API key, or scan quota. See [Use Wardori from an AI coding agent](docs/ai-agents.md).

## Benchmarks

With `v0.4.3`, 2,388 raw findings on 12 open source projects became 768 actionable ones. The [benchmarks](docs/benchmarks.md) show each project, how that compares with Trivy, where Wardori does not help, and what `v0.6.0` could not check on another 12.

## Server

    git clone https://github.com/Nguyenybin2015/wardori && cd wardori
    cp .env.example .env          # set POSTGRES_PASSWORD
    docker compose up -d          # pulls the prebuilt ghcr.io image, no build
    docker compose exec -T wardori wardori user create you@example.com --org default <<< 'a long password'

The image is `ghcr.io/nguyenybin2015/wardori` (`linux/amd64` and `linux/arm64`, Cosign-signed with SLSA build provenance). Pin a release directly with `docker pull ghcr.io/nguyenybin2015/wardori:v0.6.0`, or set `WARDORI_VERSION=v0.6.0` in `.env` instead of floating on `latest`. Open `http://localhost:8686`, create an API token under Settings, then:

    WARDORI_URL=http://localhost:8686 WARDORI_TOKEN=wdr_... wardori scan . --push

Projects with a repository URL are cloned and rescanned daily, so new CVEs in unchanged code are caught automatically. The minimal governance dashboard tracks OIDC RBAC grants, audit logs, and MTTR / 30-day open-issue trends. Put a TLS proxy in front before exposing the server. See the [self-hosting guide](docs/self-hosting.md).

## Access control

Single sign-on with any OpenID Connect provider, groups synced from it, and roles
granted per project and environment. Scan keys can be limited to one project and
environment. See [Sign-in and access](docs/sign-in.md).

![Access](docs/screenshots/access.png)

## CI

- GitHub: use this repository as an action pinned to a release commit SHA; see [Run in CI](docs/ci.md).
- GitLab: include `deploy/gitlab-ci.yml`.
- `wardori comment --report r.json --pr 12` keeps one PR comment up to date. Self-hosted forges may need `WARDORI_FORGE=github|gitlab`.
- Policy gates in `.wardori.yml` support `fail_on`, `fail_on_fixable_only`, `fail_on_reachable_only`, `verify_cmd`, and expiring `ignore` rules.
- pre-commit: `.pre-commit-hooks.yaml` ships `wardori-secrets` (commit) and `wardori-scan` (pre-push):

      # .pre-commit-config.yaml
      repos:
        - repo: https://github.com/Nguyenybin2015/wardori
          rev: v0.6.0
          hooks:
            - id: wardori-secrets
            - id: wardori-scan

## Limits

More in [what is checked per language](docs/coverage.md).

- Automatic fixes cover `package-lock.json` (npm), `pnpm-lock.yaml` (pnpm), `yarn.lock` (Classic v1 & Berry v2+), Go modules, pinned `requirements.txt`, `pyproject.toml`, `poetry.lock` (Poetry), and `uv.lock` (uv). Bun lockfiles (`bun.lock`/`bun.lockb`) and other ecosystems get a `Manual` recommendation only. Missing ecosystem CLIs fail closed to `Manual`.
- Reachability: call graph for Go only (`--deep` via `govulncheck`); import-level analysis for JS/TS and Python, with a list of the names your code uses of the package (no advisory database says which npm or PyPI function is vulnerable); other languages report `unknown`.
- Code analysis follows data across files for ES modules and Python imports, but not through CommonJS `require` with destructuring.
- Dependencies without a lockfile or exact version are not checked, only reported as `WARNING` (or exit `2` with `--strict`).
- When a Maven repository refuses requests, versions set by a parent POM may be missing. This is a `WARNING` too, and `wardori verify` exits with `2`.
- Secrets are searched in current files. Earlier commits need `--with gitleaks-history`.
- Gitleaks skips a few well-known library file names, such as `bootstrap.js`.
- Findings whose severity is unknown fail a build only with `fail_on: unknown`.
- `fix` may raise the `go` version in `go.mod` when an upgrade requires it.
- Minified JavaScript is skipped by code analysis. A JavaScript file that is syntactically broken from line 1 is skipped by Opengrep without a message.
- Transitive dependencies of a plain `requirements.txt` are not resolved.
- `# trivy:ignore` comments in infrastructure files still hide findings.
- SSO is OpenID Connect only: no SAML, no SCIM, no custom roles.
- No IDE plugin, two-way Jira/Linear sync, DAST or CSPM yet.
- Vulnerability data is public (Trivy DB, OSV); there is no private research feed.

## Data that leaves your machine

`wardori admit` sends package names and versions to the npm, PyPI, crates.io or Go module registry. CVE ids go to api.first.org (EPSS). OSV-Scanner sends package names and versions
to osv.dev. Trivy downloads its databases from container registries. The list of
exploited vulnerabilities comes from cisa.gov, or a copy on GitHub. `--deep` may
download Go modules. `--offline` prevents all of this.

For a `pom.xml`, Trivy also asks the Maven repositories named in it. Use
`--untrusted` for code you do not trust; the server and the CI templates do so for
cloned repositories and pull requests.

`--check-keys`, which is off, sends each leaked key that it finds to the service that issued it, to learn whether it
still works. See [Check whether leaked keys still work](docs/ci.md#check-whether-leaked-keys-still-work).

`wardori tools install` downloads the scanners from GitHub.

## Licence

[Apache-2.0](LICENSE). The scanners keep their own licences, see [THIRD_PARTY.md](THIRD_PARTY.md).

## Documentation

- [Install the command line](docs/install.md) ([Tiếng Việt](docs/install.vi.md))
- [Use Wardori from an AI coding agent](docs/ai-agents.md)
- [Run in CI](docs/ci.md)
- [Configuration](docs/configuration.md)
- [Self-hosting](docs/self-hosting.md)
- [Sign-in and access](docs/sign-in.md)
- [Roadmap and Anti-Roadmap](docs/roadmap.md)
- Comparisons: [vs Snyk](docs/vs-snyk.md), [vs Aikido](docs/vs-aikido.md), [vs DefectDojo](docs/vs-defectdojo.md)
- [Access rules in detail](docs/access.md)
- [Architecture and API](docs/architecture.md)
- [Contributing](CONTRIBUTING.md), [security policy](SECURITY.md), [changelog](CHANGELOG.md)
- [Third-party software](THIRD_PARTY.md); `wardori licenses` prints all licence texts
