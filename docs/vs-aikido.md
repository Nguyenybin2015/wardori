# Wardori vs Aikido

Checked against Aikido's own pages on **2026-12-26**. Prices are shown in
different currencies by region and change over time; the pricing page linked
at the end is the source of truth.

Aikido is a hosted, all-in-one application security platform that goes well
beyond code scanning: cloud posture, virtual machines, runtime protection
and AI-generated fixes sit next to SCA, SAST, secrets and container scanning.
Wardori is narrower and runs the other way: open source (Apache-2.0),
self-hosted, no account or API key for the command line, and a dashboard on
your own server. If you need code-to-cloud coverage from one vendor, Aikido
covers ground Wardori does not try to cover. If your requirement is that
code and findings stay on your infrastructure with no vendor account,
Wardori is built for that and Aikido is not.

| | Wardori | Aikido |
|---|---|---|
| Hosting | Self-hosted CLI and dashboard; `--offline` scans without network access after databases are downloaded | Hosted platform; local/on-prem scanning options exist on higher plans, the platform itself is hosted |
| Account / API key | None for the CLI; dashboard accounts are yours | Account required; repositories and cloud accounts are connected to the platform |
| Price model | Free, Apache-2.0; you pay for your own machine | Free Developer plan for 2 users and 10 repositories; paid plans are flat monthly bundles that include 10 users, starting at $300/month, with repository and asset limits per tier; Enterprise is custom |
| Scan scope | Dependencies, code (SAST), containers, IaC, secrets, licences, SBOM, by running Trivy, OSV-Scanner, Opengrep, Gitleaks and Syft | SCA, SAST and AI SAST, secrets, IaC, containers, cloud posture, VMs, DAST and runtime protection, depending on plan |
| Dashboard & SSO | Self-hosted on your own network, with OIDC single sign-on, group sync, per-project and per-environment roles, daily rescans — no user or repository cap | Hosted platform, with issue sync to Jira and Linear on paid plans; paid tiers bundle 10 users with repository caps |
| Prioritisation & CI safety | Open, point-by-point 0–1000 score (CVSS, EPSS, CISA KEV, fixability, reachability) and fail-closed `exit 2` so broken scanners never pass CI | Reachability engine and production-vs-tooling noise suppression; proprietary scoring layer |
| AI coding agents | Zero-account local `SKILL.md` for Claude Code / Cursor / Codex / Gemini CLI plus prompt-injection-escaped Markdown issue export | AI AutoFix and PR review hosted on paid plans |
| Fixes | Upgrade plan, with automatic edits for npm, Go modules and pinned `requirements.txt`; can open a pull request | AI AutoFix suggestions and pull request security review on paid plans |

## When Aikido is the better choice

- You want cloud posture, VM and runtime coverage in the same product as
  code scanning.
- You want AI-generated fixes and PR review without running anything
  yourself.
- You want a vendor support team and a hosted dashboard your whole company
  can log into today.

## Wardori's limits, stated plainly

- No cloud posture, VM, DAST or runtime protection; it scans code,
  dependencies, containers, IaC and secrets.
- Reachability is a call graph for Go only; JS/TS and Python get import-level
  analysis, and other languages get none.
- Secrets are searched in current files, not git history.
- No IDE plugin, Jira integration, SAML/SCIM or native Windows support.
- Vulnerability data is public (Trivy DB, OSV); there is no private research
  feed and no support contract.

## Sources

- [Aikido pricing](https://www.aikido.dev/pricing)
- [Aikido reachability analysis](https://help.aikido.dev/getting-started/reachability-analysis/reachability-engine-to-remove-false-positives)
- Wardori behaviour: the [README](../README.md) and
  [install guide](install.md) in this repository.
