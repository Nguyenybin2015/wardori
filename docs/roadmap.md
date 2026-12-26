# Roadmap and sponsorship

Wardori is developed in the open under the Apache-2.0 licence. Every core
security capability — multi-scanner deduplication, explainable EPSS/KEV/reachability
scoring, fail-closed CI, OIDC single sign-on, RBAC, and local AI agent support —
stays open source without feature paywalls.

## Near-term priorities

### 1. AI-native local AppSec (`wardori mcp`)
- Read-only local MCP server over stdio (`wardori_scan`, `wardori_explain`,
  `wardori_fix_plan`, `wardori_tools_status`) with zero account or quota limits.
- Next: baseline diff tool (`wardori_diff`) and container image scanning via MCP.

### 2. Triage and issue-tracker sync
- One-way and two-way issue creation for **GitHub Issues**, **GitLab Issues**,
  **Linear**, and **Jira**, preserving Wardori's fingerprint deduplication so
  re-scans update existing tickets rather than opening duplicates.
- Signed webhook delivery with retry backoff for custom SecOps pipelines.

### 3. Deeper reachability and broader auto-fix
- Extend reachability beyond Go call graphs and JS/TS + Python imports toward
  deeper symbol-level analysis for TypeScript and Python.
- Expand `wardori fix` beyond `package-lock.json`, Go modules, and pinned
  `requirements.txt` to cover `pnpm`, `yarn`, `poetry`, and `uv`.

### 4. Distribution and packaging
- Official Homebrew tap (`brew install Nguyenybin2015/tap/wardori`).
- GitHub Actions Marketplace listing and signed multi-arch GHCR images.
- Native Windows CLI builds alongside Linux and macOS.

## Contributing and corporate sponsorship

Wardori welcomes:
- **False-positive reports** using the `False positive` issue template.
- **Scanner, rule, and integration PRs** — especially Opengrep rules, reachability
  analyzers, and lockfile fixers.
- **Corporate sponsorship** via GitHub Sponsors (`.github/FUNDING.yml`) to fund
  maintainer time, CI infrastructure, rule authoring, and long-term security
  maintenance while keeping Wardori 100% Apache-2.0.
