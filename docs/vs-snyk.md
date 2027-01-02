# Wardori vs Snyk

Checked against Snyk's own pages on **2026-12-26**; prices and plan limits
checked again on **2027-01-02**. They change, and the links at the end are the
source of truth.

Wardori and Snyk overlap on scanning dependencies, code, containers, and
infrastructure as code. They differ on two architectural principles: **where
the security loop runs** and **how it behaves for AI coding agents and CI**.
Wardori (`v0.6.0`, Apache-2.0) is **AI-native and fail-closed**: it runs
entirely on your machine or server with no account, API key, or scan quota,
gives coding agents 8 local stdio MCP tools (including `wardori_verify` and `wardori_admit`) plus
`--format agent` and `wardori hook install`, fails closed (`exit 2`) whenever a
scanner crashes, and verifies dependency upgrades with automatic rollback
(`--verify` / `verify_cmd`). Snyk is a hosted commercial platform: you create
an account, authenticate with a token, and scan under metered test or credit
limits (Snyk Broker bridges private networks on Enterprise plans, but is not a
self-hosted edition).

| | Wardori (`v0.6.0`) | Snyk |
|---|---|---|
| Hosting | Self-hosted CLI, zero-DB `wardori serve --local`, or Docker + Postgres; `--offline` stops all external lookups | Hosted platform; Broker for private-network access on Enterprise plans |
| Account / API key | None for the CLI or local MCP; dashboard accounts are yours | Account and token required |
| Price model | Free, Apache-2.0; you pay for your own machine | Free plan with monthly test limits (200 Open Source, 100 Code, 300 IaC, 100 Container tests); Team starts at $25 a month, billed monthly, for up to 10 developers (the plans page does not say whether that is per developer); Enterprise is a prepaid credit subscription (1 credit = $1) drawn down per capability |
| Scan scope | Dependencies, code (SAST), containers, IaC, secrets, licences, SBOM, by running Trivy, OSV-Scanner, Opengrep, Gitleaks and Syft | Open Source (SCA), Code (SAST), Container, IaC, plus Secrets and API/Web (DAST) on the Enterprise rate card |
| AI coding agents | Local stdio MCP (`wardori mcp`, 8 read-only tools including `wardori_verify` and `wardori_admit`), token-efficient `--format agent`, `wardori hook install`, and bundled `SKILL.md` — zero account, zero quota | Snyk Studio MCP (requires Snyk account/auth and counts against plan scan limits) |
| CI & fail-closed safety | Fail-closed (`exit 2` on scanner crashes or `--strict` gaps), `--baseline`, base-branch `--policy-ref`, `fail_on_reachable_only` | Hosted PR checks and CLI tests; test counts are metered on Free and credit-drawn on Enterprise |
| Self-verifying fixes | Fail-closed upgrades across `npm`, `pnpm`, `yarn` (v1 & Berry), Go modules, `requirements.txt`, `pyproject.toml`, `poetry`, and `uv`, plus `--verify` / `verify_cmd` automatic rollback on test failure | Fix pull requests and AI-assisted fixes backed by Snyk's private vulnerability database |
| Dashboard & governance | Minimal self-hosted dashboard (`--local` or Postgres) with OIDC SSO, group sync, per-project/env RBAC, audit logs, and MTTR / 30-day trends — all in Apache-2.0 | Hosted, with reporting and integrations; SSO, RBAC, SBOM and licence compliance are Enterprise-only |
| Prioritisation & transparency | Explainable 0–1000 score showing exact points from CVSS, EPSS, CISA KEV, fix availability and reachability (Go call graph; JS/TS and Python imports) | Proprietary 0–1000 Priority Score and Risk Score with documented call-graph reachability |
| IDE / tickets | No IDE plugin, no two-way Jira sync yet | IDE plugins; Jira integration on paid plans |

## When Snyk is the better choice

- You want findings inside the IDE while you write code.
- You want a vendor's private vulnerability research and curated fix data;
  Wardori uses public data (Trivy DB, OSV) and says so.
- You need DAST/API testing, a support contract, or compliance paperwork from
  an established vendor.
- Your team would rather not run and upgrade a server at all.

## Wardori's limits, stated plainly

- Reachability is a call graph for Go only (`--deep`); JS/TS and Python get
  import-level analysis, and other languages report `unknown`.
- Auto-fix covers `npm`, `pnpm`, `yarn`, Go modules, `requirements.txt`,
  `pyproject.toml`, `poetry`, and `uv`; Bun lockfiles remain manual.
- Secrets are searched in current files. Earlier commits need
  `--with gitleaks-history`.
- Dependencies without a lockfile or exact version are reported as `WARNING`,
  not checked.
- No IDE plugin, two-way Jira/Linear sync, or SAML/SCIM yet.
- It is a young project: fewer ecosystems, integrations, and years of
  production use than Snyk.

## Sources

- [Snyk plans and pricing](https://snyk.io/plans/)
- [What is Snyk?](https://docs.snyk.io/whats-snyk)
- [Snyk reachability analysis](https://docs.snyk.io/scan-fix-and-prevent/fix/prioritize-issues-for-fixing/reachability-analysis)
- Wardori behaviour: the [README](../README.md) and
  [install guide](install.md) in this repository.
