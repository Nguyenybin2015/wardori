<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" alt="Wardori" width="270">
</picture>

[![Release](https://img.shields.io/github/v/release/Nguyenybin2015/wardori)](https://github.com/Nguyenybin2015/wardori/releases)
[![CI](https://github.com/Nguyenybin2015/wardori/actions/workflows/ci.yml/badge.svg)](https://github.com/Nguyenybin2015/wardori/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/github/license/Nguyenybin2015/wardori)](LICENSE)

**AI-Native, Fail-Closed AppSec.**
Cut scanner noise. Never let a crashed scanner pass as clean. Ship verified fixes inside your workflow.

Self-hosted, Apache-2.0 application security. Wardori deduplicates open source scanners, ranks what is actually reachable and exploited, loops directly into AI coding agents over local stdio MCP, and verifies every auto-fix with automatic rollback. No account, no API key, no scan quota.

[Website and demo](https://nguyenybin2015.github.io/wardori/) | [Documentation](https://nguyenybin2015.github.io/wardori/docs/) | [AI coding agents](docs/ai-agents.md) | [Self-hosting](docs/self-hosting.md)

</div>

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
| Fail-closed CI | `exit 0` clean, `exit 1` policy violated, `exit 2` scanner crash or incomplete coverage (`--strict`), base-branch `--policy-ref`, `fail_on_reachable_only` |
| AI Agent Loop | 8 local read-only stdio MCP tools (`wardori mcp`, including `wardori_verify`), token-efficient `--format agent`, `wardori verify`, and `wardori hook install` |
| Self-verifying Auto-Fix | Fail-closed upgrades for `npm`, `pnpm`, `yarn` (v1 & Berry), Go modules, `requirements.txt`, `pyproject.toml`, `poetry`, and `uv` — plus `--verify` / `verify_cmd` automatic rollback on test failure |
| Minimal governance dashboard | Zero-DB `wardori serve --local` in memory, or Docker Compose + PostgreSQL with OIDC SSO, per-project/env RBAC, audit logs, and MTTR / 30-day trends |
| Supply-chain hygiene | Signed multi-arch GHCR images (Cosign + SLSA provenance), SHA-256-pinned scanner downloads, and `wardori update` |

## Command line

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.ps1 | iex
```

Both installers download a prebuilt `wardori` binary and the pinned scanners, all SHA-256 verified. Update anytime with `wardori update` (or `wardori update --check`). To build from source, run `make install` (requires Go 1.27 and Node 22).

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
wardori hook install                     # wire Wardori into local AI agent hooks
```

`scan` exits with `0` when clean, `1` when the policy is violated, and `2` when a scanner failed, so a crashed scanner never passes as clean. Anything that could not be checked — such as a `package.json` without a lockfile — is emitted as a `WARNING` in every report; `--strict` turns those warnings into exit code `2`.

Other useful flags: `-o sarif=out.sarif`, `--baseline old.json` (fail only on new findings), `--only sca,code,iac,secret,license`, `--deep` (Go call graph via `govulncheck`), `--with checkov`, `--untrusted`, `--policy-ref <sha>`, `--offline` (after `wardori tools update-db .`).

## AI coding agents

Wardori ships a pure-stdlib local MCP server over stdio (`wardori mcp`) with **8 read-only tools** (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_admit`, `wardori_tools_status`), a compact `--format agent` renderer, `wardori hook install` for automatic agent loops, and the bundled [`skills/wardori-security-scan/SKILL.md`](skills/wardori-security-scan/SKILL.md). Works with Claude Code, Cursor, Codex, and Gemini CLI with no account, API key, or scan quota. See [Use Wardori from an AI coding agent](docs/ai-agents.md).

## Benchmarks

On 12 open source projects, 2,388 raw findings became 768 actionable ones. The [benchmarks](docs/benchmarks.md) show each project, how that compares with Trivy, and where Wardori does not help.

## How it compares

Checked against each vendor's own pages on 2026-12-26; details, sources, and Wardori's own limits are on the comparison pages.

| | Wardori (`v0.6.0`) | [Snyk](docs/vs-snyk.md) | [DefectDojo](docs/vs-defectdojo.md) |
|---|---|---|---|
| What it is | AI-native, fail-closed scanner + self-hosted dashboard, Apache-2.0 | Hosted commercial scanning platform | Vulnerability management hub for 500+ tools; does not scan itself |
| Hosting | Your machine or server (`--local` or Docker + Postgres) | Vendor cloud (Broker bridges private networks on Enterprise) | Self-hosted Community Edition; Pro cloud or on-premises |
| Account / API key | None for CLI or local MCP | Required | Accounts in your instance |
| Price | Free | Free with test limits; Team $25/developer/month (5–10 developers); Enterprise credits | Community free; Pro $100/month + $0.15 per finding |
| AI agent & CI safety | 8 local stdio MCP tools (`wardori_verify`, `wardori_admit`), `--format agent`, `wardori hook install`, fail-closed `exit 2`, `--verify` rollback | Hosted Snyk Studio MCP (account + plan quotas) | No local scanner MCP (Pro adds Sensei AI triage) |
| SSO & risk scoring | OIDC SSO, per-project RBAC, audit logs, and open EPSS/KEV/reachability 0–1000 score included | SSO/RBAC and SBOM on Enterprise; proprietary Priority Score | Community uses local accounts only; SSO, MFA, and EPSS/KEV prioritization are Pro-only |

Also: [Wardori vs Aikido](docs/vs-aikido.md), a hosted code-to-cloud platform. Wardori has no IDE plugin, no DAST or cloud posture scanning, and no private vulnerability research feed; if you need those, the comparison pages say which tool to pick instead.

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

See [what is checked per language](docs/coverage.md) for a table.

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

CVE ids go to api.first.org (EPSS). OSV-Scanner sends package names and versions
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
