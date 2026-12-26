# Wardori vs DefectDojo

Checked against DefectDojo's own documentation and pricing on
**2026-12-26**. Prices and feature splits change; the links at the end are
the source of truth.

These two are not the same kind of tool. **DefectDojo does not scan
anything.** It is a vulnerability management and ASPM platform: it imports
results from more than 500 security tools you already run, deduplicates
them, and gives your team one place to triage, track and report findings,
with SLAs and risk acceptance. **Wardori does the scanning itself** — it
runs Trivy, OSV-Scanner, Opengrep, Gitleaks and Syft, merges and ranks what
they find, and tracks it in its own self-hosted dashboard. The honest
comparison is "scanner plus dashboard" against "findings hub for scanners
you bring", and the two can complement each other.

| | Wardori | DefectDojo |
|---|---|---|
| What it is | Scanner and dashboard in one; open source, Apache-2.0 | Vulnerability management/ASPM; imports other tools' results. Community Edition is open source (BSD-3-Clause), Pro is commercial |
| Hosting | Self-hosted CLI and dashboard (Docker Compose + PostgreSQL) | Community Edition self-hosted; Pro as cloud or on-premises |
| Account / API key | None for the CLI; dashboard accounts are yours | Accounts in your instance; API tokens for importing from CI |
| Price model | Free; you pay for your own machine | Community Edition free; Pro pay-as-you-go is $100/month plus $0.15 per finding processed, with annual agreements sized by findings volume |
| Scan scope | Dependencies, code (SAST), containers, IaC, secrets, licences, SBOM — from its bundled scanners only | Whatever your imported tools cover: SAST, DAST, SCA, secrets, container, cloud, pentest reports and more, across 500+ parsers |
| SSO & access control | OpenID Connect SSO, group sync, and per-project / per-environment roles included in Apache-2.0 OSS | Community Edition uses local accounts only; OIDC/SAML/LDAP SSO and MFA require commercial Pro |
| Prioritisation & reachability | Transparent 0–1000 score combining CVSS, EPSS, CISA KEV, fix availability and reachability (Go call graph; JS/TS and Python imports) included in OSS | No reachability of its own; EPSS/KEV enrichment and risk-based prioritisation require commercial Pro |
| Dashboard & workflow | Built-in scanner + CVE/GHSA alias deduplication, daily rescans, fail-closed CI (`exit 2`), and safe AI Markdown export | Mature SecOps triage workflows, deduplication across 500+ tools, SLA tracking, risk acceptance and Jira integration (more trackers in Pro) |
| Fixes | Upgrade plan with automatic edits for npm, Go modules and pinned `requirements.txt`; can open a pull request | Tracks remediation; it does not fix code (Pro adds Sensei AI triage/PRs) |

## When DefectDojo is the better choice

- You already run several scanners (including DAST or pentest tooling) and
  need one deduplicated backlog with SLAs and audit-friendly reporting.
- You need findings from tools Wardori does not run, or a mature triage
  workflow with risk acceptance.
- Your security team, not your developers, owns the queue.

## Wardori's limits, stated plainly

- It only reports what its own bundled scanners find; there is no generic
  import for third-party scanner reports.
- Reachability is a call graph for Go only; JS/TS and Python get import-level
  analysis.
- Secrets are searched in current files, not git history.
- No IDE plugin, Jira integration, SAML/SCIM or native Windows support.
- Triage depth (SLAs, risk acceptance, many issue trackers) is where
  DefectDojo is ahead; Wardori's dashboard is younger and smaller.

## Sources

- [DefectDojo documentation](https://docs.defectdojo.com/)
- [DefectDojo supported tools](https://docs.defectdojo.com/supported_tools/)
- [DefectDojo pricing](https://defectdojo.com/pricing)
- Wardori behaviour: the [README](../README.md) and
  [install guide](install.md) in this repository.
