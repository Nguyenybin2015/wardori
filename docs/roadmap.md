# Roadmap and Anti-Roadmap

Wardori is developed in the open under the Apache-2.0 licence. Every core
capability — multi-scanner deduplication, explainable EPSS/KEV/reachability
scoring, fail-closed CI, local AI agent MCP/hooks, self-verifying auto-fix,
and OIDC SSO/RBAC — stays open source without feature paywalls.

## Shipped in `v0.4.0`

- **AI Agent Verification Loop**: 7 local read-only stdio MCP tools (`wardori_scan`,
  `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`,
  `wardori_verify`, `wardori_tools_status`), compact `--format agent` output,
  `wardori verify`, and `wardori hook install`.
- **Self-Verifying Auto-Fix**: fail-closed upgrades across `npm`, `pnpm`, `yarn`
  (Classic v1 & Berry v2+), Go modules, pinned `requirements.txt`, `pyproject.toml`,
  `poetry.lock`, and `uv.lock`, plus `--verify` and `.wardori.yml` `verify_cmd`
  with automatic rollback on verification failure.
- **Tighter Noise & Governance Controls**: `fail_on_reachable_only` policy gating,
  zero-DB `wardori serve --local`, OIDC RBAC, Policy/Expiry Audit, MTTR/Noise
  trends, and SHA-256-verified `wardori update`.

## Near-term priorities

### 1. Reproducible noise-reduction benchmarks
- Publish open, reproducible benchmark runs on pinned Go, TypeScript, and Python
  repositories comparing raw scanner alert volume against deduplicated,
  reachable, policy-blocking findings in `README.md`.

### 2. Deeper reachability and broader ecosystem support
- Extend reachability beyond Go call graphs (`govulncheck`) and JS/TS + Python
  import analysis toward symbol-level reachability for TypeScript and Python.
- Add Bun lockfile (`bun.lock`) support to `wardori fix` once upstream lockfile
  mutation is deterministic and fail-closed.

### 3. Triage and issue-tracker sync
- One-way and two-way issue creation for **GitHub Issues**, **GitLab Issues**,
  **Linear**, and **Jira**, preserving Wardori's fingerprint deduplication so
  re-scans update existing tickets instead of opening duplicates.
- Signed webhook delivery with retry backoff for custom SecOps pipelines.

### 4. Distribution and packaging
- Official Homebrew tap (`brew install Nguyenybin2015/tap/wardori`) and GitHub
  Actions Marketplace listing.
- Native Windows CLI builds alongside Linux and macOS (currently supported via WSL2).

## Anti-Roadmap (What Wardori deliberately will not build)

Clear boundaries keep Wardori fast, auditable, and maintainable. Wardori
deliberately refuses to build:

- **No hosted SaaS lock-in or account wall**: the CLI and local MCP server will
  never require a vendor account, API key, telemetry opt-in, or per-seat /
  per-scan quota.
- **No enterprise paywall on core security**: OIDC SSO, per-project RBAC,
  EPSS/KEV prioritization, and local MCP will never be gated behind a paid
  "Pro" tier.
- **No opaque "AI magic score"**: every priority point (0–1000) must remain
  deterministic and explainable from CVSS, EPSS, CISA KEV, fixability, and
  reachability.
- **No silent fail-open mode**: a crashed scanner or missing binary will never
  be turned into a green `exit 0` check by default.
- **No code-to-cloud / runtime platform bloat**: Wardori will not become a DAST
  scanner, CSPM/cloud posture suite, VM agent, or WAF/runtime blocker. Use
  dedicated tools (or platforms like Aikido) if you need cloud and runtime
  coverage.
- **No 500-tool generic ASPM ingestion hub**: Wardori focuses on running its own
  tightly integrated, fail-closed scanners and minimal governance dashboard. If
  you need a universal SecOps findings warehouse for third-party pentest and
  DAST tools, use DefectDojo.

## Contributing and corporate sponsorship

Wardori welcomes:
- **False-positive reports** using the `False positive` issue template.
- **Scanner, rule, and integration PRs** — especially Opengrep rules, reachability
  analyzers, and fail-closed lockfile fixers.
- **Corporate sponsorship** via GitHub Sponsors (`.github/FUNDING.yml`) to fund
  maintainer time, CI infrastructure, rule authoring, and long-term security
  maintenance while keeping Wardori 100% Apache-2.0.
