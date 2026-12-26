# Wardori v0.3.0 Launch Kit

Engineering-first drafts for launching Wardori `v0.3.0` using real CLI text output
and static dashboard screenshots (no video). Keep every claim grounded in the
repository, and leave the limits section intact — security engineers trust
honest scope boundaries.

## What's new in v0.3.0

- **`wardori mcp`** — pure-stdlib JSON-RPC 2.0 local MCP server over stdio with 6 read-only tools (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_tools_status`). No account, API key, or scan quota.
- **`wardori serve --local`** — zero-database read-only dashboard straight from a live scan or saved JSON report (no PostgreSQL or Docker needed).
- **`wardori update`** — self-upgrade command verified against release `checksums.txt` (SHA-256) with atomic binary replacement.
- **Expanded fail-closed auto-fix** — `internal/fix/` now supports `pnpm-lock.yaml`, `yarn.lock` (Classic v1 & Berry v2+), `pyproject.toml`, `poetry.lock`, and `uv.lock`, falling back to `Manual` with an explicit reason when the ecosystem CLI is not on `PATH` (also enforced in `wardori_fix_plan`).

## Honest limits today

- No IDE extension yet.
- No Jira/Linear two-way sync yet.
- No DAST or cloud posture (CSPM) scanning.
- Call-graph reachability is Go-only (`govulncheck`); JS/TS and Python use import-level reachability.
- Auto-fix covers `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, Go modules, `requirements.txt`, `pyproject.toml`, `poetry.lock`, and `uv.lock` — Bun lockfiles (`bun.lock`/`bun.lockb`) remain manual.

---

## Week 1 — Global & Vietnamese Launch (space posts 1–2 days apart)

### 1. Reddit

Attach 1–2 real screenshots (`docs/screenshots/overview.png`, `docs/screenshots/issues.png`, or `docs/screenshots/access.png`) plus real CLI output from `wardori scan .`.

#### `r/selfhosted`
**Title**: Wardori v0.3.0 (Apache-2.0) – Self-hosted AppSec scanner & dashboard with OIDC SSO, plus a new zero-DB `--local` mode

**Body**:
I built **Wardori** for teams and homelabs that want dependency, SAST, container, IaC, secret, and licence scanning without sending code or findings to a vendor cloud — and without hitting an SSO paywall.

What's in `v0.3.0`:
- **Try it without Postgres**: `wardori serve --local` opens the full read-only web dashboard straight from a local scan or JSON report.
- **Single Compose stack for teams**: multi-arch `ghcr.io/nguyenybin2015/wardori:v0.3.0` (`linux/amd64`, `linux/arm64`, Cosign-signed + SLSA provenance) + PostgreSQL.
- **Included in Apache-2.0**: OIDC SSO (Google Workspace, Entra ID, Okta, Keycloak), group sync, per-project/environment RBAC, daily scheduled rescans, and Slack alerts.
- **Built-in updates**: `wardori update` verifies SHA-256 against `checksums.txt` before atomically replacing the binary.
- **Local AI agent integration**: `wardori mcp` exposes 6 read-only tools over stdio with no account or quota.

Honest limits: no IDE plugin, no Jira sync, no DAST/CSPM, call-graph reachability is Go-only, and Bun lockfiles stay manual.

*(Attach `docs/screenshots/overview.png` and `docs/screenshots/access.png` + CLI output)*

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

#### `r/devsecops` & `r/netsec`
**Title**: Wardori v0.3.0 (Apache-2.0) – Fail-closed AppSec orchestrator (Trivy + OSV + Opengrep + Gitleaks + Syft) with EPSS/KEV scoring, local MCP, and pnpm/yarn/poetry/uv auto-fix

**Body**:
Most teams end up gluing together Trivy, OSV-Scanner, Semgrep/Opengrep, and Gitleaks in CI, then drowning in duplicate SARIF output — or paying enterprise prices just to get OIDC SSO and EPSS/KEV prioritization.

Wardori wraps those scanners into one Go binary + optional self-hosted dashboard:
- **Alias deduplication** across Trivy and OSV-Scanner (CVE/GHSA).
- **Explainable 0–1000 score** showing exact points from CVSS, EPSS, CISA KEV, fixability, and reachability (Go call graph via `govulncheck`; import analysis for JS/TS and Python).
- **CI safety**: fail-closed `exit 2` on scanner errors, `--baseline` for new findings only, `--untrusted` for untrusted repos, and `--policy-ref` to load `.wardori.yml` from the base branch so a PR cannot weaken its own gate.
- **Local MCP (`wardori mcp`)**: 6 read-only stdio tools (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_tools_status`) for Claude Code / Cursor / Codex / Gemini CLI without an account or scan quota.
- **Fail-closed auto-fix**: now supports `pnpm-lock.yaml`, `yarn.lock` (Classic v1 & Berry v2+), `pyproject.toml`, `poetry.lock`, and `uv.lock` in addition to npm, Go modules, and `requirements.txt`. Missing CLIs move upgrades to `Manual` with an explicit reason instead of mutating manifests.
- **Zero-DB preview**: `wardori serve --local` launches the dashboard from a JSON report or directory scan.

Honest limits: no DAST/CSPM, no Jira sync, no IDE extension, Go-only call-graph reachability, Bun lockfiles manual.

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

#### `r/golang`
**Title**: Wardori v0.3.0 – Apache-2.0 AppSec scanner & dashboard in Go (pure-stdlib stdio MCP server, 7 direct deps, atomic writes + env allowlist)

**Body**:
Sharing `v0.3.0` of **Wardori** — a single Go binary (CLI + embedded web server/worker) that orchestrates OSS security scanners in parallel, deduplicates by CVE/GHSA alias, enriches with EPSS/CISA KEV and `govulncheck` reachability, and serves a dashboard either backed by PostgreSQL (`pgx/v5`) or in-memory (`wardori serve --local`).

Go-specific engineering notes from this release:
- **Minimal dependency tree**: `go.mod` has only 7 direct dependencies (`cobra`, `pgx/v5`, `go-oidc/v3`, `oauth2`, `x/crypto`, `x/mod`, `yaml.v3`).
- **Pure-stdlib MCP server (`internal/mcp`)**: newline-delimited JSON-RPC 2.0 over stdio with a 16 MiB frame cap, serving 6 read-only tools (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_tools_status`).
- **Atomic file writes & explicit env allowlist**: `wardori update` verifies SHA-256 via `crypto/subtle.ConstantTimeCompare` and writes via temp file + `Sync` + `Rename`; `internal/fix/` stages lockfile updates in isolated temp dirs using a strict `allowedEnv` allowlist and fails closed (`FilterAvailableTools`) if a CLI is missing.
- **Fail-closed CI & self-scan**: `exit 0` clean, `exit 1` policy violated, `exit 2` incomplete/scanner error, and the repo scans itself in CI with `--strict`.

Repo: https://github.com/Nguyenybin2015/wardori
Release: https://github.com/Nguyenybin2015/wardori/releases/tag/v0.3.0

---

### 2. Dev.to & Hashnode Technical Articles

#### Article 1 — Escaping Snyk's per-seat/credit pricing & replacing Snyk Studio MCP with `wardori mcp`
```yaml
title: "Replacing per-seat AppSec quotas and Snyk Studio MCP with a local, Apache-2.0 MCP server"
tags: security, mcp, opensource, devsecops
canonical_url: https://nguyenybin2015.github.io/wardori/
```

**Outline & key points**:
1. **Why per-seat and credit-based AppSec pricing clashes with AI coding agents**:
   - Agents scan frequently (after edits, before commits, during PR review). Metered cloud scans burn through quotas fast and send local code context to third-party servers.
2. **Meet `wardori mcp` (v0.3.0)**:
   - Pure-stdlib JSON-RPC 2.0 over stdio, zero account, zero API key, zero cloud upload.
   - 6 read-only tools: `wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_tools_status`.
   - 6-line `.mcp.json` snippet for Claude Code / Cursor / Codex / Gemini CLI.
3. **Human-in-the-loop safety**:
   - `wardori_fix_plan` is strictly read-only and fails closed via `FilterAvailableTools` when `pnpm`/`yarn`/`poetry`/`uv` is missing.
   - `wardori_diff` compares a baseline report against a head report or live scan so agents only touch PR regressions, not historical debt.
   - `wardori_container_scan` rejects flag-like image references (starting with `-`).
4. **Honest trade-offs vs Snyk**:
   - Where Snyk still wins (IDE extension, proprietary DB/deep JS/Python dataflow, enterprise vendor support).
   - Where Wardori wins (Apache-2.0, self-hosted, no scan quota, transparent 0–1000 scoring, local stdio MCP, `wardori serve --local`).

#### Article 2 — Self-hosted AppSec architecture: Wardori vs DefectDojo OSS
```yaml
title: "Self-hosted AppSec without the SSO paywall: Wardori v0.3.0 vs DefectDojo OSS"
tags: selfhosted, security, devsecops, golang
canonical_url: https://nguyenybin2015.github.io/wardori/
```

**Outline & key points**:
1. **The hidden gap in OSS AppSec dashboards**:
   - DefectDojo OSS is a mature findings aggregator, but it doesn't run scanners for you — and features like OIDC SSO and EPSS/KEV prioritization sit behind the commercial Pro tier.
2. **Wardori's single-binary architecture**:
   - Runs Trivy, OSV-Scanner, Opengrep, Gitleaks, and Syft directly in parallel -> CVE/GHSA alias deduplication -> transparent EPSS + CISA KEV + reachability scoring (0–1000).
   - Two deployment modes: `wardori serve --local` (zero Postgres, zero Docker for local triage) and single Docker Compose stack with PostgreSQL for teams (OIDC SSO, group sync, RBAC included in Apache-2.0).
3. **Fail-closed CI as a first-class invariant**:
   - `exit 2` on scanner errors or incomplete coverage (`--strict`), plus `--policy-ref` to read `.wardori.yml` from the base branch.
4. **Safe dependency remediation (`v0.3.0`)**:
   - Isolated staging directories, filtered `.npmrc`, strict env allowlist, and fail-closed support across npm, pnpm, yarn (v1 & Berry), Go, `requirements.txt`, `pyproject.toml`, Poetry, and uv.
5. **Honest limits & roadmap**:
   - DefectDojo still has a much larger ecosystem of third-party scanner importers and mature enterprise workflows; Wardori focuses on being a lean, batteries-included scanner + dashboard with honest boundaries.

---

### 3. Cộng đồng Việt Nam (Viblo & Unikorn)

#### Viblo — Bài 1 (Chuyển thể từ Article 1)
**Tiêu đề**: Chạy quét bảo mật cục bộ cho Claude Code / Cursor bằng `wardori mcp` — không tốn seat/credit, không gửi code lên cloud

**Tags**: `DevSecOps`, `Security`, `Open Source`, `AI`, `MCP`

**Nội dung chính**:
- Đặt vấn đề: AI coding agent (Claude Code, Cursor, Codex, Gemini CLI) gọi quét bảo mật liên tục trong lúc viết code. Nếu dùng mô hình tính phí theo seat/credit hoặc cloud MCP, chi phí tăng nhanh và mã nguồn chưa commit phải đi qua máy chủ bên thứ ba.
- Giải pháp: **Wardori v0.3.0** (Apache-2.0, viết bằng Go) cung cấp `wardori mcp` thuần stdlib qua stdio với 6 tool read-only (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_tools_status`).
- Demo cấu hình `.mcp.json` tối giản và output CLI thật từ `wardori scan .`.
- Giải thích cơ chế an toàn: `wardori_fix_plan` chỉ đọc (không tự sửa file), fail-closed khi thiếu CLI (`pnpm`/`yarn`/`poetry`/`uv`), và `wardori_container_scan` chặn tham số bắt đầu bằng `-`.
- Giới hạn thực tế & link:
  - Repo: https://github.com/Nguyenybin2015/wardori
  - Docs: https://nguyenybin2015.github.io/wardori/

#### Viblo — Bài 2 (Chuyển thể từ Article 2)
**Tiêu đề**: Tự host hệ thống AppSec không bị khóa OIDC SSO và EPSS/KEV: So sánh kiến trúc Wardori v0.3.0 và DefectDojo OSS

**Tags**: `Self-Hosted`, `AppSec`, `DevSecOps`, `Golang`, `Docker`

**Nội dung chính**:
- Phân tích bài toán tự host AppSec: DefectDojo OSS mạnh về quản lý finding nhưng không tự chạy scanner, còn OIDC SSO và EPSS/KEV lại nằm ở bản Pro.
- Kiến trúc Wardori v0.3.0: orchestrate song song Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft -> gộp trùng theo alias CVE/GHSA -> chấm điểm minh bạch 0–1000 (CVSS + EPSS + CISA KEV + reachability).
- 2 chế độ triển khai: `wardori serve --local` (không cần Postgres/Docker) và Docker Compose có sẵn OIDC SSO + RBAC trong bản Apache-2.0.
- Cơ chế CI fail-closed (`exit 0/1/2`, `--strict`, `--policy-ref`) và tự động nâng cấp dependency có kiểm tra CLI (`pnpm`, `yarn`, `poetry`, `uv`, `npm`, `go`, `requirements.txt`).
- Đính kèm ảnh chụp dashboard thật + bảng so sánh trung thực giới hạn giữa hai công cụ.

#### Unikorn — Ra mắt sản phẩm open-source Wardori v0.3.0
**Tên sản phẩm**: Wardori (`v0.3.0`)
**Tagline**: Công cụ quét bảo mật AppSec self-hosted mã nguồn mở (Apache-2.0) tích hợp MCP server cục bộ cho AI coding agents.

**Mô tả ngắn (đính kèm `docs/screenshots/overview.png`, `docs/screenshots/issues.png` và output CLI thật)**:
Wardori là một binary Go duy nhất kết hợp các công cụ bảo mật mã nguồn mở (Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft) thành một pipeline quét thống nhất, gộp trùng CVE/GHSA và chấm điểm ưu tiên minh bạch 0–1000 dựa trên CVSS, EPSS, CISA KEV và reachability.

Điểm mới trong **v0.3.0**:
- `wardori mcp`: MCP server thuần stdlib qua stdio gồm 6 tool read-only cho Claude Code, Cursor, Codex, Gemini CLI — không cần tài khoản hay API key.
- `wardori serve --local`: mở dashboard web trực tiếp từ báo cáo JSON hoặc lần quét tại máy, không cần cài PostgreSQL hay Docker.
- `wardori update`: tự nâng cấp có kiểm tra SHA-256 từ `checksums.txt` và ghi file nguyên tử.
- Auto-fix mở rộng theo nguyên tắc fail-closed cho `pnpm-lock.yaml`, `yarn.lock` (Classic v1 & Berry v2+), `pyproject.toml`, `poetry.lock`, `uv.lock`.

**Giới hạn hiện tại (nói thẳng)**: chưa có IDE extension, chưa sync 2 chiều Jira/Linear, chưa hỗ trợ DAST/CSPM, call-graph reachability mới hỗ trợ Go, và lockfile của Bun vẫn cần nâng cấp thủ công.

Rất mong nhận phản hồi, star hoặc báo cáo false positive từ cộng đồng builder Việt Nam!
- GitHub: https://github.com/Nguyenybin2015/wardori
- Docs & Demo: https://nguyenybin2015.github.io/wardori/

---

## Week 2 — Backlinks, Directories & Community Follow-up

### Awesome-list PR snippets

- **`awesome-selfhosted`** (Security / Vulnerability Scanning):
  `- [Wardori](https://nguyenybin2015.github.io/wardori/) - Self-hosted application security scanner and dashboard combining Trivy, OSV-Scanner, Opengrep, Gitleaks, and Syft with EPSS/KEV ranking, OIDC SSO, and a zero-DB local mode. ([Source Code](https://github.com/Nguyenybin2015/wardori)) \`Apache-2.0\` \`Go\``
- **`awesome-appsec`**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) - Apache-2.0 multi-scanner AppSec CLI and self-hosted dashboard with alias deduplication, explainable EPSS/KEV/reachability scoring, fail-closed CI, OIDC SSO, and fail-closed auto-fix.`
- **`awesome-devsecops`**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) - Fail-closed AppSec orchestrator (Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft) with base-branch policy verification (`--policy-ref`), EPSS/KEV scoring, and self-hosted OIDC dashboard.`
- **`awesome-mcp-servers`**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) 🏠 - Pure-stdlib local stdio MCP server (`wardori mcp`) exposing 6 read-only AppSec tools (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_tools_status`) with no account or quota.`

### Agent Skills directories
- Skill file: `skills/wardori-security-scan/SKILL.md`
- MCP command: `wardori mcp` (stdio, zero-account, read-only)

### Post-launch triage
- Monitor GitHub Issues (`.github/ISSUE_TEMPLATE/false_positive.yml`, `scanner_request.yml`) and Discussions (`Show and tell`, `Ideas / New Scanners`, `Q&A`) daily during Weeks 1–2 to respond quickly to false-positive reports.
