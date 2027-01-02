# Wardori vs DefectDojo

Checked against DefectDojo's own documentation and pricing on
**2026-12-26**. Prices and feature splits change; the links at the end are
the source of truth.

These two solve different problems. **DefectDojo does not scan anything.** It
is a vulnerability management and ASPM hub: it imports results from more than
500 security tools you already run, deduplicates them, and gives a SecOps team
one place to triage, track SLAs, and manage risk acceptance. **Wardori
(`v0.6.0`) is an AI-native, fail-closed AppSec engine** — it runs Trivy,
OSV-Scanner, Opengrep, Gitleaks, and Syft directly, deduplicates and scores
findings, plugs into AI coding agents over local stdio MCP (8 tools including
`wardori_verify`), verifies auto-fixes with automatic rollback, and includes a
minimal governance dashboard (`--local` or PostgreSQL with OIDC RBAC). The
honest comparison is "developer-and-agent-first fail-closed scanner + minimal
dashboard" against "SecOps findings warehouse for scanners you bring", and the
two can complement each other.

| | Wardori (`v0.6.0`) | DefectDojo |
|---|---|---|
| What it is | AI-native, fail-closed scanner + minimal governance dashboard; Apache-2.0 | Vulnerability management/ASPM hub; imports other tools' results. Community Edition is open source (BSD-3-Clause), Pro is commercial |
| Hosting | Self-hosted CLI, zero-DB `wardori serve --local`, or Docker Compose + PostgreSQL | Community Edition self-hosted; Pro as cloud or on-premises |
| Account / API key | None for the CLI or local MCP; dashboard accounts are yours | Accounts in your instance; API tokens for importing from CI |
| Price model | Free; you pay for your own machine | Community Edition free; Pro pay-as-you-go is $100/month plus $0.15 per finding processed, with annual agreements sized by findings volume |
| Scan scope | Dependencies, code (SAST), containers, IaC, secrets, licences, SBOM — from its bundled fail-closed scanners | Whatever your imported tools cover: SAST, DAST, SCA, secrets, container, cloud, pentest reports and more, across 500+ parsers |
| AI coding agents & CI safety | 8 local stdio MCP tools (`wardori mcp`, including `wardori_verify` and `wardori_admit`), `--format agent`, `wardori hook install`, fail-closed `exit 2`, `fail_on_reachable_only`, base-branch `--policy-ref` | No local scanner MCP or fail-closed scanner runner; Pro adds Sensei AI triage/PRs inside the hub |
| SSO & governance | OIDC SSO, group sync, per-project/env RBAC, audit logs, and MTTR / 30-day trends included in Apache-2.0 OSS | Community Edition uses local accounts only; OIDC/SAML/LDAP SSO and MFA require commercial Pro |
| Prioritisation & reachability | Transparent 0–1000 score combining CVSS, EPSS, CISA KEV, fix availability and reachability (Go call graph; JS/TS and Python imports) included in OSS | No reachability of its own; EPSS/KEV enrichment and risk-based prioritisation require commercial Pro |
| Self-verifying fixes | Fail-closed upgrades across `npm`, `pnpm`, `yarn`, Go modules, `requirements.txt`, `pyproject.toml`, `poetry`, and `uv` + `--verify` / `verify_cmd` automatic rollback | Tracks remediation; does not run or verify local lockfile fixes (Pro adds Sensei AI PRs) |

## When DefectDojo is the better choice

- You already run many scanners (including DAST or pentest tooling) and need
  one deduplicated SecOps backlog with SLAs and audit-friendly reporting.
- You need findings from tools Wardori does not run, or a mature triage
  workflow with formal risk acceptance.
- Your security team, rather than developers and AI coding agents, owns the
  queue.

## Wardori's limits, stated plainly

- It only reports what its own bundled scanners find; there is deliberately no
  500-tool generic importer (see [Anti-Roadmap](roadmap.md#anti-roadmap-what-wardori-deliberately-will-not-build)).
- Reachability is a call graph for Go only (`--deep`); JS/TS and Python get
  import-level analysis.
- Auto-fix covers `npm`, `pnpm`, `yarn`, Go modules, `requirements.txt`,
  `pyproject.toml`, `poetry`, and `uv`; Bun lockfiles remain manual.
- Secrets are searched in current files. Earlier commits need
  `--with gitleaks-history`.
- No IDE plugin, two-way Jira/Linear sync, or SAML/SCIM yet.
- Triage depth (SLAs, risk acceptance, many issue trackers) is where
  DefectDojo is ahead; Wardori's dashboard is intentionally minimal.

## Sources

- [DefectDojo documentation](https://docs.defectdojo.com/)
- [DefectDojo supported tools](https://docs.defectdojo.com/supported_tools/)
- [DefectDojo pricing](https://defectdojo.com/pricing)
- Wardori behaviour: the [README](../README.md) and
  [install guide](install.md) in this repository.
