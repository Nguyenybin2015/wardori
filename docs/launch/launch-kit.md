# Wardori Launch Kit

Engineering-first drafts for launching Wardori without marketing hype. Keep every
claim grounded in the repository, and leave the limits section intact — security
engineers trust honest scope boundaries.

## 1. Show HN (Hacker News)

**Title**
Show HN: Wardori – Self-hosted AppSec scanner with OIDC SSO, EPSS/KEV scoring, and fail-closed CI (Apache-2.0)

**Post body**
Hi HN,

I built Wardori, a self-hosted, Apache-2.0 application security scanner and dashboard written in Go and TypeScript.

Instead of inventing another proprietary scanner or charging per seat/credit, Wardori orchestrates proven open-source engines (Trivy, OSV-Scanner, Opengrep with 140 original rules, Gitleaks, Syft, plus optional Checkov/Grype), merges duplicate findings across CVE/GHSA aliases, and ranks them on an explainable 0–1000 priority score combining CVSS, EPSS, CISA KEV, fix availability, and reachability.

A few design choices I cared about most:
- **Zero account, zero API key for the CLI**: `wardori scan .` works standalone locally or in CI, and `--offline` works after caching databases.
- **Fail-closed CI**: exit 0 = clean, exit 1 = policy violated, exit 2 = scanner error or missing coverage (`--strict`), so a broken tool never silently passes a PR.
- **No SSO or scoring tax**: OIDC single sign-on, group sync, per-project/environment RBAC, and EPSS/KEV/reachability scoring are all included in Apache-2.0.
- **AI coding agent ready**: ships a read-only local MCP server (`wardori mcp`) and `SKILL.md` so Claude Code, Cursor, Codex, and Gemini CLI can scan and inspect fix plans locally with no account or quota, plus prompt-injection-escaped Markdown issue export.

Honest limits today: no IDE plugin, no Jira sync yet, no DAST/cloud posture, call-graph reachability is Go-only (JS/TS and Python use import analysis), and auto-fix currently covers npm (`package-lock.json`), Go modules, and pinned `requirements.txt`.

Repo: https://github.com/Nguyenybin2015/wardori
Docs and live demo: https://nguyenybin2015.github.io/wardori/

I would love feedback on the scoring model, false positives on your repos, and which integrations (Linear/Jira, pnpm/poetry auto-fix, deeper JS/Python reachability) matter most to you.

## 2. Reddit (`r/selfhosted`, `r/devsecops`, `r/netsec`, `r/golang`)

### `r/selfhosted`
**Title**: Wardori (Apache-2.0) – Self-hosted AppSec scanner & dashboard in one Docker Compose stack, with OIDC SSO included

**Body**:
I built **Wardori** for teams and self-hosted setups that want dependency, SAST, container, IaC, secret, and licence scanning without sending code or findings to a vendor cloud — and without hitting an SSO paywall.

- **Single Compose stack**: prebuilt multi-arch `ghcr.io/nguyenybin2015/wardori` (`linux/amd64`, `linux/arm64`, Cosign-signed + SLSA provenance) + PostgreSQL.
- **Included in OSS**: OIDC SSO (Google Workspace, Entra ID, Okta, Keycloak), group sync, per-project/environment RBAC, daily scheduled rescans, and Slack alerts.
- **No telemetry, no licence key**: runs completely on your network.

*(Attach `docs/screenshots/overview.png` and `docs/screenshots/access.png`)*

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

### `r/devsecops` & `r/netsec`
**Title**: Open-source, fail-closed AppSec orchestrator (Trivy + OSV + Opengrep + Gitleaks + Syft) with transparent EPSS/KEV scoring and local MCP

**Body**:
Most teams end up gluing together Trivy, OSV-Scanner, Semgrep/Opengrep, and Gitleaks in CI, then drowning in duplicate SARIF output — or paying enterprise prices just to get OIDC SSO and EPSS/KEV prioritization.

Wardori wraps those scanners into one Go binary + optional self-hosted dashboard:
- **Alias deduplication** across Trivy and OSV-Scanner (CVE/GHSA).
- **Explainable 0–1000 score** showing exact points from CVSS, EPSS, CISA KEV, fixability, and reachability (Go call graph via `govulncheck`; import analysis for JS/TS and Python).
- **CI safety**: fail-closed `exit 2` on scanner errors, `--baseline` for new findings only, `--untrusted` for untrusted repos, and `--policy-ref` to load `.wardori.yml` from the base branch so a PR cannot weaken its own gate.
- **Local MCP (`wardori mcp`)**: read-only stdio MCP server for Claude Code / Cursor / Codex / Gemini CLI without an account or scan quota.

We also published honest, dated comparison pages (with Wardori's own limits stated up front) against Snyk, Aikido, and DefectDojo.

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

### `r/golang`
**Title**: Wardori – Apache-2.0 AppSec scanner & dashboard in Go (orchestrates Trivy/OSV/Opengrep/Gitleaks, Go call-graph reachability, stdlib stdio MCP server)

**Body**:
Sharing a Go project I've been building: **Wardori** — a single Go binary (CLI + embedded web server/worker) that runs OSS security scanners in parallel, merges findings by CVE/GHSA alias, enriches with EPSS/CISA KEV and Go call-graph reachability (`govulncheck`), and serves a self-hosted dashboard backed by PostgreSQL (`pgx/v5`).

A few Go-specific engineering notes:
- Minimal dependency tree (`go.mod` has only 7 direct dependencies: `cobra`, `pgx/v5`, `go-oidc`, `oauth2`, `x/crypto`, `x/mod`, `yaml.v3`).
- Pure-stdlib JSON-RPC 2.0 MCP server (`wardori mcp`) for AI coding agents.
- Strict fail-closed exit codes (`0` clean, `1` policy violation, `2` incomplete/scanner error) and self-scanned in CI.

Repo: https://github.com/Nguyenybin2015/wardori

## 3. Dev.to / Hashnode Technical Article

**Frontmatter**
```yaml
title: "Why we built a self-hosted, Apache-2.0 AppSec scanner with OIDC SSO and transparent EPSS/KEV scoring"
tags: security, opensource, devsecops, selfhosted
canonical_url: https://nguyenybin2015.github.io/wardori/
```

**Outline & key sections**:
1. **The two traps in modern AppSec**:
   - Commercial SaaS (credit-based billing, per-seat pricing, Enterprise-only SSO/RBAC/SBOM, black-box priority scores).
   - OSS findings hubs that don't scan themselves and gate OIDC SSO + EPSS/KEV prioritization behind commercial Pro tiers.
2. **Architecture**:
   - Parallel orchestration (Trivy + OSV-Scanner + Opengrep + Gitleaks + Syft) -> CVE/GHSA alias deduplication -> EPSS + CISA KEV + reachability scoring (0–1000) -> CLI (`table`/`json`/`sarif`/`html`) + optional self-hosted PostgreSQL dashboard.
3. **Why fail-closed CI (`exit 2`) and `--policy-ref` matter**:
   - Show a real failure mode where a missing lockfile or broken scanner silently passes CI, and how `--strict` + base-branch policy reading closes that loophole.
4. **Zero-account local MCP (`wardori mcp`) for AI coding agents**:
   - Show the 6-line `.mcp.json` snippet and explain why read-only `wardori_fix_plan` keeps humans in the loop before `--apply`.
5. **What Wardori does NOT do yet** (honest limits + link to `docs/roadmap.md` and GitHub Discussions).

## 4. Awesome Lists & Community Directories (PR Snippets)

- **awesome-selfhosted** (Security / Vulnerability Scanning):
  `- [Wardori](https://nguyenybin2015.github.io/wardori/) - Self-hosted application security scanner and dashboard combining Trivy, OSV-Scanner, Opengrep, Gitleaks, and Syft with EPSS/KEV ranking and OIDC SSO. ([Source Code](https://github.com/Nguyenybin2015/wardori)) \`Apache-2.0\` \`Go\``
- **awesome-appsec** / **awesome-devsecops**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) - Apache-2.0 multi-scanner AppSec CLI and self-hosted dashboard with alias deduplication, explainable EPSS/KEV/reachability scoring, fail-closed CI, OIDC SSO, and a local stdio MCP server.`
- **Agent Skills / MCP Directories**:
  - Skill path: `skills/wardori-security-scan/SKILL.md`
  - MCP command: `wardori mcp` (stdio, zero-account, read-only)
