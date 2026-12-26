# Wardori vs Snyk

Checked against Snyk's own pages on **2026-12-26**. Prices and plan limits
change; the links at the end are the source of truth.

Wardori and Snyk overlap on scanning dependencies, code, containers and
infrastructure as code. They differ most in where the platform runs and what
you need before the first scan: Wardori is open source (Apache-2.0), runs
entirely on your machine or your server, and the command line needs no
account and no API key. Snyk is a hosted commercial platform: you create an
account, authenticate the CLI and integrations with a token, and your results
live in Snyk's cloud. Snyk Broker can connect Snyk to private networks on
Enterprise plans, but that is a bridge to the hosted platform, not a
self-hosted edition of it.

| | Wardori | Snyk |
|---|---|---|
| Hosting | Self-hosted CLI and dashboard; nothing needs to leave your network except the public data lookups listed in the README, and `--offline` stops those | Hosted platform; Broker for private-network access on Enterprise plans |
| Account / API key | None for the CLI; dashboard accounts are yours | Account and token required |
| Price model | Free, Apache-2.0; you pay for your own machine | Free plan with monthly test limits (200 Open Source, 100 Code, 300 IaC, 100 Container tests); Team $25 per contributing developer per month, minimum 5 and maximum 10 developers; Enterprise is a prepaid credit subscription (1 credit = $1) drawn down per capability |
| Scan scope | Dependencies, code (SAST), containers, IaC, secrets, licences, SBOM, by running Trivy, OSV-Scanner, Opengrep, Gitleaks and Syft | Open Source (SCA), Code (SAST), Container, IaC, plus Secrets and API/Web (DAST) on the Enterprise rate card |
| Dashboard & SSO | Self-hosted, with OIDC single sign-on, group sync, per-project and per-environment roles, daily rescans — all in Apache-2.0 | Hosted, with reporting and integrations; SSO, RBAC, SBOM and licence compliance are Enterprise-only |
| Prioritisation & transparency | Explainable 0–1000 score showing exact points from CVSS, EPSS, CISA KEV, fix availability and reachability (Go call graph; JS/TS and Python imports) | Proprietary 0–1000 Priority Score and Risk Score with documented call-graph reachability |
| CI & PR gating | Fail-closed (`exit 2` on scanner errors), `--baseline` for new findings only, base-branch `.wardori.yml` policy protection | Hosted PR checks and CLI tests; test counts are metered on Free and credit-drawn on Enterprise |
| AI coding agents | Zero-account local `SKILL.md` for Claude Code / Cursor / Codex / Gemini CLI plus prompt-injection-escaped Markdown issue export | Snyk Studio MCP (requires Snyk account/auth and plan scan limits) |
| Fixes | Upgrade plan, with automatic edits for npm, Go modules and pinned `requirements.txt`; can open a pull request | Fix pull requests and AI-assisted fixes, with a private vulnerability database behind them |
| IDE / tickets | No IDE plugin, no Jira integration | IDE plugins; Jira integration on paid plans |

## When Snyk is the better choice

- You want findings inside the IDE while you write code.
- You want a vendor's private vulnerability research and curated fix data;
  Wardori uses public data (Trivy DB, OSV) and says so.
- You need DAST/API testing, a support contract, or compliance paperwork from
  an established vendor.
- Your team would rather not run and upgrade a server at all.

## Wardori's limits, stated plainly

- Reachability is a call graph for Go only; JS/TS and Python get import-level
  analysis, and other languages get none.
- Secrets are searched in current files, not git history.
- Dependencies without a lockfile or exact version are reported, not checked.
- No IDE plugin, Jira integration, SAML/SCIM or native Windows support.
- It is a young project: fewer ecosystems, integrations and years of
  production use than Snyk.

## Sources

- [Snyk plans and pricing](https://snyk.io/plans/)
- [What is Snyk?](https://docs.snyk.io/whats-snyk)
- [Snyk reachability analysis](https://docs.snyk.io/scan-fix-and-prevent/fix/prioritize-issues-for-fixing/reachability-analysis)
- Wardori behaviour: the [README](../README.md) and
  [install guide](install.md) in this repository.
