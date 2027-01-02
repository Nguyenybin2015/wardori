# Roadmap and Anti-Roadmap

Wardori is developed in the open under the Apache-2.0 licence. Every core
capability — multi-scanner deduplication, explainable EPSS/KEV/reachability
scoring, fail-closed CI, local AI agent MCP/hooks, self-verifying auto-fix,
and OIDC SSO/RBAC — stays open source without feature paywalls.

## In `v0.6.0`

- **Proof for agent changes**: `wardori admit` checks a package before it is installed, `wardori scan --receipt`
  records what was and was not checked, and `wardori fix --pr` publishes only after build, tests and a clean rescan.
- **8 local read-only stdio MCP tools**: the 7 of `v0.4.0` and `wardori_admit`.

## Shipped in `v0.4.0`

- **AI Agent Verification Loop**: local read-only stdio MCP tools (`wardori_scan`,
  `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`,
  `wardori_verify`, `wardori_tools_status`), compact `--format agent` output,
  `wardori verify`, and `wardori hook install`.
- **Self-Verifying Auto-Fix**: fail-closed upgrades across `npm`, `pnpm`, `yarn`
  (Classic v1 & Berry v2+), Go modules, pinned `requirements.txt`, `pyproject.toml`,
  `poetry.lock`, and `uv.lock`, plus `--verify` and `.wardori.yml` `verify_cmd`
  with automatic rollback on verification failure.
- **Tighter Noise & Governance Controls**: `fail_on_reachable_only` policy gating,
  Noise Reduction Summary, zero-DB `wardori serve --local`, OIDC RBAC, audit logs,
  MTTR / 30-day trends, and SHA-256-verified `wardori update`.

## Near-term priorities

### 1. Less noise in code and secret findings
- The [benchmarks](benchmarks.md) show what is left: sample keys in test fixtures and path traversal findings that
  need a human.

### 2. Deeper reachability and broader ecosystem support
- Symbol-level reachability for TypeScript and Python waits for data. In December 2026 none of the roughly 15,500 reviewed
  npm and PyPI advisories on GitHub named the vulnerable function as data. Until that changes, issues list what your
  code uses of a package, for a person or an assistant to compare with the advisory.
- Add Bun lockfile (`bun.lock`) support to `wardori fix` once upstream lockfile
  mutation is deterministic and fail-closed.

### 3. Distribution and packaging
- Official Homebrew tap (`brew install Nguyenybin2015/tap/wardori`) and GitHub
  Actions Marketplace listing.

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
  reachability. AI triage, off at first, gives a second opinion on one issue
  when a person asks, and changes no score.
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
