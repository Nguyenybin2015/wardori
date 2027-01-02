# Wardori vs Aikido

Checked against Aikido's own pages on **2026-12-26**. Prices are shown in
different currencies by region and change over time; the pricing page linked
at the end is the source of truth.

Aikido is a hosted, all-in-one code-to-cloud platform that goes well beyond
code scanning: cloud posture, virtual machines, DAST, runtime protection, and
hosted AI AutoFix sit next to SCA, SAST, secrets, and container scanning.
Wardori (`v0.6.0`, Apache-2.0) takes the opposite, focused path: **AI-native,
fail-closed AppSec** that runs locally or on your own server with zero account
or telemetry. Instead of a broad cloud platform, Wardori focuses on cutting
scanner noise, giving local AI coding agents a verified scan-fix-verify loop
(8 stdio MCP tools, `--format agent`, `wardori hook install`), failing closed
on scanner crashes (`exit 2`), and rolling back broken dependency upgrades
automatically (`--verify` / `verify_cmd`).

| | Wardori (`v0.6.0`) | Aikido |
|---|---|---|
| Hosting | Self-hosted CLI, zero-DB `wardori serve --local`, or Docker + Postgres; `--offline` scans with zero network access after DB sync | Hosted platform; local/on-prem scanning options exist on higher plans, the platform itself is hosted |
| Account / API key | None for the CLI or local MCP; dashboard accounts are yours | Account required; repositories and cloud accounts are connected to the platform |
| Price model | Free, Apache-2.0; you pay for your own machine | Free Developer plan for 2 users and 10 repositories; paid plans are flat monthly bundles that include 10 users, starting at $300/month, with repository and asset limits per tier; Enterprise is custom |
| Scan scope | Dependencies, code (SAST), containers, IaC, secrets, licences, SBOM (Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft) | SCA, SAST and AI SAST, secrets, IaC, containers, cloud posture, VMs, DAST and runtime protection, depending on plan |
| AI coding agents | 8 local stdio MCP tools (`wardori mcp`, including `wardori_verify` and `wardori_admit`), `--format agent`, `wardori hook install`, and `SKILL.md` — runs on your laptop with no account or quota | Hosted AI AutoFix and PR review on paid plans |
| Prioritisation & fail-closed CI | Transparent, point-by-point 0–1000 score (CVSS, EPSS, CISA KEV, fixability, reachability), `fail_on_reachable_only`, base-branch `--policy-ref`, and fail-closed `exit 2` | Reachability engine and production-vs-tooling noise suppression; proprietary scoring layer |
| Self-verifying fixes | Fail-closed lockfile upgrades (`npm`, `pnpm`, `yarn`, Go, `requirements.txt`, `pyproject.toml`, `poetry`, `uv`) + `--verify` / `verify_cmd` automatic rollback on test failure | AI AutoFix suggestions and pull request security review on paid plans |
| Dashboard & governance | Minimal self-hosted dashboard (`--local` or Postgres) with OIDC SSO, group sync, per-project/env RBAC, audit logs, and MTTR / 30-day trends — no user or repo cap | Hosted platform, with issue sync to Jira and Linear on paid plans; paid tiers bundle 10 users with repository caps |

## When Aikido is the better choice

- You want cloud posture, VM, DAST, and runtime coverage in the same product
  as code scanning.
- You want hosted AI-generated code fixes and PR review without running
  anything yourself.
- You want a vendor support team and a hosted dashboard your whole company can
  log into today.

## Wardori's limits, stated plainly

- No cloud posture, VM, DAST, or runtime protection — deliberately excluded
  (see [Anti-Roadmap](roadmap.md#anti-roadmap-what-wardori-deliberately-will-not-build)).
- Reachability is a call graph for Go only (`--deep`); JS/TS and Python get
  import-level analysis, and other languages report `unknown`.
- Auto-fix covers `npm`, `pnpm`, `yarn`, Go modules, `requirements.txt`,
  `pyproject.toml`, `poetry`, and `uv`; Bun lockfiles remain manual.
- Secrets are searched in current files. Earlier commits need
  `--with gitleaks-history`.
- No IDE plugin, two-way Jira/Linear sync, or SAML/SCIM yet.
- Vulnerability data is public (Trivy DB, OSV); there is no private research
  feed and no support contract.

## Sources

- [Aikido pricing](https://www.aikido.dev/pricing)
- [Aikido reachability analysis](https://help.aikido.dev/getting-started/reachability-analysis/reachability-engine-to-remove-false-positives)
- Wardori behaviour: the [README](../README.md) and
  [install guide](install.md) in this repository.
