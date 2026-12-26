<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" alt="Wardori" width="270">
</picture>

[![Release](https://img.shields.io/github/v/release/Nguyenybin2015/wardori)](https://github.com/Nguyenybin2015/wardori/releases)
[![CI](https://github.com/Nguyenybin2015/wardori/actions/workflows/ci.yml/badge.svg)](https://github.com/Nguyenybin2015/wardori/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/github/license/Nguyenybin2015/wardori)](LICENSE)

**AI-Native, Fail-Closed AppSec.**
Read 90% less. Never let a crashed scanner pass as clean. Ship verified fixes inside your workflow.

Self-hosted, Apache-2.0 application security. Wardori deduplicates open source scanners, ranks what is actually reachable and exploited, loops directly into AI coding agents over local stdio MCP, and verifies every auto-fix with automatic rollback. No account, no API key, no scan quota.

[Website and demo](https://nguyenybin2015.github.io/wardori/) | [Documentation](https://nguyenybin2015.github.io/wardori/docs/) | [AI coding agents](docs/ai-agents.md) | [Self-hosting](docs/self-hosting.md)

</div>

![Overview](docs/screenshots/overview.png)

## Capabilities (`v0.4.0`)

| Area | What Wardori does |
|---|---|
| Vulnerable dependencies (SCA) | Trivy + OSV-Scanner, deduplicated across CVE and GHSA aliases |
| Code analysis (SAST) | Opengrep with 140 original rules (JS/TS, Python, Go, Java, PHP, Ruby, C#) |
| Container images | Trivy, optional Grype (`wardori container <image>`) |
| Infrastructure as Code | Trivy, optional Checkov (Terraform, Kubernetes, Dockerfile) |
| Secrets | Gitleaks — values are always redacted in every output format |
| Licences & SBOM | Trivy licence inventory + allow/deny policy; CycloneDX and SPDX SBOMs via Syft |
| Explainable priority (0–1000) | Point-by-point score from CVSS, EPSS, CISA KEV, fix availability, and reachability (Go call graph; JS/TS and Python imports) |
| Fail-closed CI | `exit 0` clean, `exit 1` policy violated, `exit 2` scanner crash or incomplete coverage (`--strict`), base-branch `--policy-ref`, `fail_on_reachable_only` |
| AI Agent Loop | 7 local read-only stdio MCP tools (`wardori mcp`, including `wardori_verify`), token-efficient `--format agent`, `wardori verify`, and `wardori hook install` |
| Self-verifying Auto-Fix | Fail-closed upgrades for `npm`, `pnpm`, `yarn` (v1 & Berry), Go modules, `requirements.txt`, `pyproject.toml`, `poetry`, and `uv` — plus `--verify` / `verify_cmd` automatic rollback on test failure |
| Minimal governance dashboard | Zero-DB `wardori serve --local` in memory, or Docker Compose + PostgreSQL with OIDC SSO, per-project/env RBAC, Policy/Expiry Audit, and MTTR / Noise trends |
| Supply-chain hygiene | Signed multi-arch GHCR images (Cosign + SLSA provenance), SHA-256-pinned scanner downloads, and `wardori update` |

## Noise-Reduction Benchmark (Framework — Real Measurements Pending)

> **Transparency note:** Wardori does not publish synthetic or estimated benchmark numbers. The table below defines the reproducible benchmark protocol across real Go, TypeScript, and Python repositories. Cells marked `[Pending real measurement]` will be filled only after running the pinned `v0.4.0` binary on public benchmark targets and publishing the raw command logs.

| Target stack | Benchmark repo (pinned commit) | Raw alerts (Trivy + OSV + Opengrep + Gitleaks) | Deduplicated findings | Actionable high-priority / reachable (`fail_on: high`) | Measured noise reduction |
|---|---|---|---|---|---|
| Go | `[Pending real measurement]` | `[Pending]` | `[Pending]` | `[Pending]` | `[Pending]` |
| TypeScript (Node) | `[Pending real measurement]` | `[Pending]` | `[Pending]` | `[Pending]` | `[Pending]` |
| Python | `[Pending real measurement]` | `[Pending]` | `[Pending]` | `[Pending]` | `[Pending]` |

Reproducible measurement method (to be executed on `v0.4.0`):
1. Run each underlying scanner (`trivy`, `osv-scanner`, `opengrep`, `gitleaks`) directly on the pinned commit and sum total raw alerts.
2. Run `wardori scan . --deep -o json=wardori.json` on the same commit and record deduplicated finding count and policy-blocking actionable count (with `fail_on_reachable_only` noted separately).
3. Publish exact versions, commit SHAs, and raw JSON counts alongside the numbers.

## Command line

Linux and macOS (on Windows, use WSL2):

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
```

This installs a prebuilt `wardori` binary and the pinned scanners, all SHA-256 verified. Update anytime with `wardori update` (or `wardori update --check`). To build from source, run `make install` (requires Go 1.27 and Node 22).

```bash
wardori init                             # starter .wardori.yml policy
wardori scan .                           # ranked findings, fail-closed exit codes
wardori scan . --format agent            # compact, token-efficient output for AI coding agents
wardori scan . -o html=report.html       # standalone browser report, no server needed
wardori serve --local                    # interactive local dashboard in RAM, no Postgres needed
wardori scan . --only secret             # leaked passwords and keys only, fast
wardori container alpine:latest          # container image scan
wardori sbom . -o sbom.json              # CycloneDX / SPDX SBOM
wardori fix .                            # show upgrade plan (touches nothing)
wardori fix . --apply --verify           # apply upgrades + run verify_cmd; rollback on failure
wardori verify --baseline before.json .  # confirm patched findings are closed without regressions
wardori hook install                     # wire Wardori into local AI agent hooks
```

`scan` exits with `0` when clean, `1` when the policy is violated, and `2` when a scanner failed, so a crashed scanner never passes as clean. Anything that could not be checked — such as a `package.json` without a lockfile — is emitted as a `WARNING` in every report; `--strict` turns those warnings into exit code `2`.

Other useful flags: `-o sarif=out.sarif`, `--baseline old.json` (fail only on new findings), `--only sca,code,iac,secret,license`, `--deep` (Go call graph via `govulncheck`), `--with checkov`, `--untrusted`, `--policy-ref <sha>`, `--offline` (after `wardori tools update-db .`).

## AI coding agents

Wardori ships a pure-stdlib local MCP server over stdio (`wardori mcp`) with **7 read-only tools** (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_tools_status`), a compact `--format agent` renderer, `wardori hook install` for automatic agent loops, and the bundled [`skills/wardori-security-scan/SKILL.md`](skills/wardori-security-scan/SKILL.md). Works with Claude Code, Cursor, Codex, and Gemini CLI with no account, API key, or scan quota. See [Use Wardori from an AI coding agent](docs/ai-agents.md).

## How it compares

Checked against each vendor's own pages on 2026-12-26; details, sources, and Wardori's own limits are on the comparison pages.

| | Wardori (`v0.4.0`) | [Snyk](docs/vs-snyk.md) | [DefectDojo](docs/vs-defectdojo.md) |
|---|---|---|---|
| What it is | AI-native, fail-closed scanner + self-hosted dashboard, Apache-2.0 | Hosted commercial scanning platform | Vulnerability management hub for 500+ tools; does not scan itself |
| Hosting | Your machine or server (`--local` or Docker + Postgres) | Vendor cloud (Broker bridges private networks on Enterprise) | Self-hosted Community Edition; Pro cloud or on-premises |
| Account / API key | None for CLI or local MCP | Required | Accounts in your instance |
| Price | Free | Free with test limits; Team $25/developer/month (5–10 developers); Enterprise credits | Community free; Pro $100/month + $0.15 per finding |
| AI agent & CI safety | 7 local stdio MCP tools (`wardori_verify`), `--format agent`, `wardori hook install`, fail-closed `exit 2`, `--verify` rollback | Hosted Snyk Studio MCP (account + plan quotas) | No local scanner MCP (Pro adds Sensei AI triage) |
| SSO & risk scoring | OIDC SSO, per-project RBAC, Policy/Expiry Audit, and open EPSS/KEV/reachability 0–1000 score included | SSO/RBAC and SBOM on Enterprise; proprietary Priority Score | Community uses local accounts only; SSO, MFA, and EPSS/KEV prioritization are Pro-only |

Also: [Wardori vs Aikido](docs/vs-aikido.md), a hosted code-to-cloud platform. Wardori has no IDE plugin, no DAST or cloud posture scanning, and no private vulnerability research feed; if you need those, the comparison pages say which tool to pick instead.

## Server

    git clone https://github.com/Nguyenybin2015/wardori && cd wardori
    cp .env.example .env          # set POSTGRES_PASSWORD
    docker compose up -d          # pulls the prebuilt ghcr.io image, no build
    docker compose exec -T wardori wardori user create you@example.com --org default <<< 'a long password'

The image is `ghcr.io/nguyenybin2015/wardori` (`linux/amd64` and `linux/arm64`, Cosign-signed with SLSA build provenance). Pin a release directly with `docker pull ghcr.io/nguyenybin2015/wardori:v0.4.0`, or set `WARDORI_VERSION=v0.4.0` in `.env` instead of floating on `latest`. Open `http://localhost:8686`, create an API token under Settings, then:

    WARDORI_URL=http://localhost:8686 WARDORI_TOKEN=wdr_... wardori scan . --push

Projects with a repository URL are cloned and rescanned daily, so new CVEs in unchanged code are caught automatically. The minimal governance dashboard tracks OIDC RBAC grants, policy and ignore-expiry audits, and MTTR / noise-reduction trends. Put a TLS proxy in front before exposing the server. See the [self-hosting guide](docs/self-hosting.md).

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
          rev: v0.4.0
          hooks:
            - id: wardori-secrets
            - id: wardori-scan

## Limits

- Automatic fixes cover `package-lock.json` (npm), `pnpm-lock.yaml` (pnpm), `yarn.lock` (Classic v1 & Berry v2+), Go modules, pinned `requirements.txt`, `pyproject.toml`, `poetry.lock` (Poetry), and `uv.lock` (uv). Bun lockfiles (`bun.lock`/`bun.lockb`) and other ecosystems get a `Manual` recommendation only. Missing ecosystem CLIs fail closed to `Manual`.
- Reachability: call graph for Go only (`--deep` via `govulncheck`); import-level analysis for JS/TS and Python; other languages report `unknown`.
- Code analysis follows data across files for ES modules and Python imports, but not through CommonJS `require` with destructuring.
- Dependencies without a lockfile or exact version are not checked, only reported as `WARNING` (or exit `2` with `--strict`).
- Secrets are searched in current files, not in git history.
- Gitleaks skips a few well-known library file names, such as `bootstrap.js`.
- Findings whose severity is unknown fail a build only with `fail_on: unknown`.
- `fix` may raise the `go` version in `go.mod` when an upgrade requires it.
- Minified JavaScript is skipped by code analysis. A JavaScript file that is syntactically broken from line 1 is skipped by Opengrep without a message.
- Transitive dependencies of a plain `requirements.txt` are not resolved.
- `# trivy:ignore` comments in infrastructure files still hide findings.
- SSO is OpenID Connect only: no SAML, no SCIM, no custom roles.
- No IDE plugin, two-way Jira/Linear sync, DAST, CSPM, or native Windows binary yet.
- Vulnerability data is public (Trivy DB, OSV); there is no private research feed.

## Data that leaves your machine

CVE ids go to api.first.org (EPSS). OSV-Scanner sends package names and versions
to osv.dev. Trivy downloads its databases from container registries. The list of
exploited vulnerabilities comes from cisa.gov, or a copy on GitHub. `--deep` may
download Go modules. `--offline` prevents all of this.

For a `pom.xml`, Trivy also asks the Maven repositories named in it. Use
`--untrusted` for code you do not trust; the server and the CI templates do so for
cloned repositories and pull requests.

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
