# Wardori v0.4.0 Launch Kit

Engineering-first launch drafts for **Wardori `v0.4.0`** built around the
first-principles positioning: **AI-Native, Fail-Closed AppSec — read 90% less,
never let a crashed scanner pass as clean, and ship self-verifying fixes inside
your workflow.**

Use real CLI text output and static dashboard screenshots only. Keep every claim
grounded in the repository, never fabricate benchmark numbers, and keep the
honest limits section intact.

## What's new in `v0.4.0`

- **AI Agent Verification Loop (`wardori mcp`, `--format agent`, `wardori verify`, `wardori hook install`)** — pure-stdlib local stdio MCP server now exposes **7 read-only tools** (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_tools_status`). `--format agent` cuts token bloat for LLM context windows, `wardori verify` confirms patched findings are closed without regressions, and `wardori hook install` wires Wardori directly into local agent hooks.
- **Self-Verifying Auto-Fix (`--verify` & `verify_cmd`)** — fail-closed lockfile upgrades across `npm`, `pnpm`, `yarn` (Classic v1 & Berry v2+), Go modules, pinned `requirements.txt`, `pyproject.toml`, `poetry.lock`, and `uv.lock`. Running with `--verify` executes `verify_cmd` from `.wardori.yml` and rolls back changes automatically if tests or builds fail.
- **Tighter Noise & Fail-Closed Governance** — `fail_on_reachable_only` policy gating, `exit 2` on scanner crashes or `--strict` coverage gaps, base-branch `--policy-ref`, zero-DB `wardori serve --local`, plus OIDC RBAC, Policy/Expiry Audit, and MTTR/Noise trends in the self-hosted server.

## Honest limits today

- No IDE extension yet.
- No two-way Jira/Linear sync yet.
- No DAST, CSPM/cloud posture, or runtime WAF (deliberately out of scope — see `docs/roadmap.md` Anti-Roadmap).
- Call-graph reachability is Go-only (`--deep` via `govulncheck`); JS/TS and Python use import-level reachability.
- Auto-fix covers `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, Go modules, pinned `requirements.txt`, `pyproject.toml`, `poetry.lock`, and `uv.lock`; Bun lockfiles remain manual.
- Public benchmark numbers on Go / TypeScript / Python repos are tracked in a reproducible framework in `README.md` and will only be published after real `v0.4.0` runs.

---

## Week 1 — Global & Vietnamese Launch (space posts 1–2 days apart)

### 1. Reddit

Attach 1–2 real screenshots (`docs/screenshots/overview.png`, `docs/screenshots/issues.png`, or `docs/screenshots/access.png`) plus real CLI output from `wardori scan . --format agent`.

#### `r/selfhosted`
**Title**: Wardori v0.4.0 (Apache-2.0) – AI-native, fail-closed self-hosted AppSec with zero-DB `--local` mode, OIDC RBAC, and self-verifying auto-fix

**Body**:
I built **Wardori** for teams and homelabs that want real AppSec without sending uncommitted code to a vendor cloud, burning per-scan quotas, or hitting an enterprise paywall for OIDC SSO.

What's in `v0.4.0`:
- **Zero-DB locally, minimal governance for teams**: run `wardori serve --local` to inspect a scan or JSON report in memory with no Postgres or Docker, or deploy the signed multi-arch `ghcr.io/nguyenybin2015/wardori:v0.4.0` image (Cosign + SLSA provenance) with Docker Compose for OIDC SSO, per-project/env RBAC, Policy/Expiry Audit, and MTTR/Noise trends.
- **AI Agent Loop over local stdio**: `wardori mcp` exposes 7 read-only tools (including `wardori_verify`), `--format agent` strips JSON boilerplate for LLM context windows, and `wardori hook install` wires local coding-agent hooks with zero account or quota.
- **Fail-closed by default**: `exit 2` whenever a scanner crashes or `--strict` catches an unpinned manifest — a broken scan never passes as green.
- **Self-verifying auto-fix**: upgrades lockfiles across `npm`, `pnpm`, `yarn`, Go, `requirements.txt`, `pyproject.toml`, `poetry`, and `uv`, and rolls back automatically if `verify_cmd` fails (`--verify`).
- **Built-in verified updates**: `wardori update` checks SHA-256 against `checksums.txt` before atomically replacing the binary.

Honest limits: no IDE plugin, no two-way Jira sync, no DAST/CSPM (deliberately on our Anti-Roadmap), call-graph reachability is Go-only, and Bun lockfiles stay manual.

*(Attach `docs/screenshots/overview.png` and `docs/screenshots/access.png` + CLI output)*

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

#### `r/devsecops` & `r/netsec`
**Title**: Wardori v0.4.0 (Apache-2.0) – AI-native, fail-closed AppSec: 7 local MCP tools (`wardori_verify`), `fail_on_reachable_only`, and `--verify` auto-fix rollback

**Body**:
Running raw Trivy, OSV-Scanner, Opengrep, and Gitleaks in CI creates three recurring failure modes: alert fatigue from duplicate findings, silent passes when a scanner crashes mid-job, and AI coding agents burning cloud scan quotas or shipping unverified patches.

**Wardori v0.4.0** (Apache-2.0, Go) addresses those directly:
- **Noise cutting with explainable math**: CVE/GHSA alias deduplication, transparent 0–1000 scoring (CVSS, EPSS, CISA KEV, fixability, reachability), and a new `fail_on_reachable_only` policy gate in `.wardori.yml`.
- **Fail-closed CI invariant**: `exit 0` clean, `exit 1` policy violated, `exit 2` scanner failure or `--strict` coverage gap, plus `--baseline`, `--untrusted`, and `--policy-ref` to load `.wardori.yml` from the base branch.
- **Closed AI Agent Verification Loop**: 7 read-only local stdio MCP tools (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_tools_status`), compact `--format agent` output, and `wardori hook install`.
- **Self-verifying auto-fix**: fail-closed lockfile remediation for `npm`, `pnpm`, `yarn` (v1 & Berry), Go, `requirements.txt`, `pyproject.toml`, `poetry`, and `uv`. With `--verify`, Wardori runs `verify_cmd` and rolls back automatically on failure.
- **Minimal governance dashboard**: `wardori serve --local` (in-memory) or Docker + Postgres with OIDC RBAC, Policy/Expiry Audit, and MTTR/Noise trends.

Honest limits: no DAST/CSPM, no Jira sync, no IDE extension, Go-only call-graph reachability (import-level for JS/TS and Python), Bun lockfiles manual.

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

#### `r/golang`
**Title**: Wardori v0.4.0 – AI-native, fail-closed AppSec binary in Go (pure-stdlib 7-tool stdio MCP, `--verify` rollback, atomic updates)

**Body**:
Sharing `v0.4.0` of **Wardori** — a single Go binary (CLI + embedded web server/worker) that orchestrates OSS security scanners fail-closed, exposes a local stdio MCP server for AI coding agents, and verifies dependency upgrades with automatic rollback.

Go engineering notes:
- **Minimal direct dependencies**: small, auditable `go.mod` with a pure-stdlib newline-delimited JSON-RPC 2.0 MCP server (`internal/mcp`) exposing 7 read-only tools (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_tools_status`).
- **Fail-closed remediation with rollback**: `internal/fix/` stages upgrades in isolated directories using a strict `allowedEnv` allowlist, fails closed to `Manual` when an ecosystem CLI (`pnpm`/`yarn`/`poetry`/`uv`) is missing, and rolls back automatically when `verify_cmd` exits non-zero under `--verify`.
- **Token-efficient output & hooks**: `--format agent` for compact deterministic output, `wardori verify` for post-patch checks, and `wardori hook install` for local agent workflows.
- **Zero-DB or PostgreSQL**: `wardori serve --local` runs the dashboard in memory; the server mode uses `pgx/v5` with OIDC RBAC, Policy/Expiry Audit, and MTTR/Noise trends.

Repo: https://github.com/Nguyenybin2015/wardori
Releases: https://github.com/Nguyenybin2015/wardori/releases

---

### 2. Dev.to & Hashnode Technical Articles

#### Article 1 — Closing the AI Coding Agent Security Loop Locally (`wardori mcp` + `wardori_verify` + `--verify` rollback)
```yaml
title: "AI-Native, Fail-Closed AppSec: Closing the scan-fix-verify loop locally with 7 MCP tools"
tags: security, mcp, opensource, devsecops
canonical_url: https://nguyenybin2015.github.io/wardori/
```

**Outline & key points**:
1. **Why legacy AppSec breaks when AI agents write code**:
   - Agents scan on every edit; metered cloud APIs burn quotas and send uncommitted code off-machine.
   - Raw scanner JSON wastes context tokens, and unverified patches often break builds or fail to close the finding.
2. **Inside Wardori v0.4.0's AI Agent Loop**:
   - 7 pure-stdlib local stdio MCP tools (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_tools_status`) with zero account or quota.
   - Compact `--format agent` output + one-command `wardori hook install`.
3. **Self-verifying auto-fix with rollback**:
   - `wardori fix . --apply --verify` runs `verify_cmd` from `.wardori.yml` and restores original lockfiles automatically if tests fail across `npm`, `pnpm`, `yarn`, Go, `requirements.txt`, `pyproject.toml`, `poetry`, and `uv`.
4. **Honest trade-offs vs Snyk & Aikido**:
   - Where hosted platforms still win (IDE plugins, DAST/CSPM, proprietary research feeds).
   - Where Wardori wins (Apache-2.0, local stdio MCP, fail-closed `exit 2`, `fail_on_reachable_only`, transparent 0–1000 scoring, Anti-Roadmap focus).

#### Article 2 — Fail-Closed AppSec & Minimal Governance without the SSO Paywall
```yaml
title: "Fail-Closed AppSec without bloat: why Wardori v0.4.0 ships OIDC RBAC, --local mode, and an Anti-Roadmap"
tags: selfhosted, security, devsecops, golang
canonical_url: https://nguyenybin2015.github.io/wardori/
```

**Outline & key points**:
1. **The hidden failure mode in CI security**:
   - Scanners crash, hit OOM, or skip manifests without lockfiles — and many pipelines still exit `0`.
   - Wardori enforces `exit 2` on scanner errors and `--strict` coverage gaps, plus base-branch `--policy-ref` so a PR cannot weaken `.wardori.yml`.
2. **Noise control that stays auditable**:
   - CVE/GHSA alias deduplication, open 0–1000 scoring (CVSS + EPSS + CISA KEV + reachability), and `fail_on_reachable_only`.
3. **Minimal governance dashboard (`--local` or Postgres)**:
   - Zero-DB `wardori serve --local` for instant triage; Docker Compose + Postgres for OIDC SSO, per-project/env RBAC, Policy/Expiry Audit, and MTTR/Noise trends — all in Apache-2.0.
4. **Why we published an Anti-Roadmap**:
   - Clear boundaries against DefectDojo (500-tool SecOps hub) and Aikido (code-to-cloud/runtime suite).

---

### 3. Cộng đồng Việt Nam (Viblo & Unikorn)

#### Viblo — Bài 1 (AI-Native AppSec & vòng lặp scan-fix-verify cục bộ)
**Tiêu đề**: AppSec AI-Native & Fail-Closed cho Claude Code / Cursor với Wardori v0.4.0: 7 MCP tool cục bộ, `--format agent` và auto-fix tự rollback

**Tags**: `DevSecOps`, `Security`, `Open Source`, `AI`, `MCP`

**Nội dung chính**:
- **Bài toán thực tế**: Khi dùng AI coding agent (Claude Code, Cursor, Codex, Gemini CLI), agent cần quét bảo mật liên tục sau mỗi lần sửa code. Nếu dùng cloud AppSec tính phí theo seat/credit, chi phí tăng nhanh, mã nguồn chưa commit phải đi ra ngoài, JSON thô từ scanner tốn hàng nghìn token, và bản vá của AI dễ làm gãy test mà không ai kiểm chứng.
- **Cách Wardori v0.4.0 giải quyết theo First Principles**:
  - **Cắt nhiễu trước khi vào prompt**: gộp trùng CVE/GHSA giữa Trivy + OSV-Scanner + Opengrep + Gitleaks, chấm điểm minh bạch 0–1000 (CVSS, EPSS, CISA KEV, reachability), xuất ngắn gọn bằng `--format agent`.
  - **7 MCP tool read-only qua stdio (`wardori mcp`)**: `wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_tools_status` — không cần tài khoản, không API key, không giới hạn lượt quét.
  - **Tự động hóa trong luồng làm việc**: `wardori hook install` cài hook cục bộ cho agent, còn `wardori verify` / `wardori_verify` kiểm chứng lại sau khi vá để chắc chắn lỗi đã đóng và không sinh lỗi mới.
  - **Self-verifying Auto-Fix**: hỗ trợ `npm`, `pnpm`, `yarn` (v1 & Berry), Go, `requirements.txt`, `pyproject.toml`, `poetry`, `uv`; dùng `wardori fix . --apply --verify` để chạy `verify_cmd` trong `.wardori.yml` và tự rollback nếu test fail.
- **Giới hạn thực tế (nói thẳng)**: chưa có IDE extension, chưa sync 2 chiều Jira/Linear, call-graph reachability mới hỗ trợ Go (JS/TS và Python ở mức import), Bun lockfile vẫn nâng cấp thủ công.
- **Liên kết**:
  - GitHub: https://github.com/Nguyenybin2015/wardori
  - Docs: https://nguyenybin2015.github.io/wardori/

#### Viblo — Bài 2 (Fail-Closed CI, Dashboard tối giản & Anti-Roadmap)
**Tiêu đề**: Vì sao scanner crash không bao giờ được phép pass CI: Kiến trúc Fail-Closed AppSec và Dashboard tối giản của Wardori v0.4.0

**Tags**: `Self-Hosted`, `AppSec`, `DevSecOps`, `Golang`, `Docker`

**Nội dung chính**:
- **Lỗ hổng thầm lặng trong CI**: Khi scanner bị lỗi mạng, OOM hoặc gặp `package.json` không có lockfile, nhiều pipeline vẫn trả về xanh. Wardori thiết kế **fail-closed**: `exit 0` sạch, `exit 1` vi phạm policy, `exit 2` scanner crash hoặc thiếu phạm vi kiểm tra (`--strict`), kết hợp `--policy-ref` đọc `.wardori.yml` từ base branch để PR không thể tự nới lỏng luật.
- **Kiểm soát nhiễu có cơ sở**: cờ `fail_on_reachable_only` và `verify_cmd` trong `.wardori.yml`, chấm điểm 0–1000 minh bạch từng điểm cộng.
- **Dashboard tối giản cho governance**:
  - Chạy nhanh không cần Postgres/Docker bằng `wardori serve --local`.
  - Triển khai cho team bằng Docker Compose với image đa kiến trúc ký Cosign + SLSA, tích hợp sẵn OIDC SSO, phân quyền RBAC theo project/environment, Policy/Expiry Audit và biểu đồ xu hướng MTTR/Noise — hoàn toàn trong bản Apache-2.0.
- **Anti-Roadmap**: giải thích vì sao Wardori chủ động không làm DAST/CSPM/WAF hay hub import 500 tool như DefectDojo, để giữ hệ thống gọn, nhanh và dễ kiểm toán.
- Đính kèm ảnh chụp dashboard thật + so sánh trung thực với Snyk, Aikido và DefectDojo.

#### Unikorn — Ra mắt sản phẩm open-source Wardori v0.4.0
**Tên sản phẩm**: Wardori (`v0.4.0`)
**Tagline**: AI-Native, Fail-Closed AppSec mã nguồn mở (Apache-2.0) — đọc ít đi 90%, không bao giờ lọt lỗi do scanner crash, và tự vá có kiểm chứng ngay trong luồng làm việc.

**Mô tả ngắn (đính kèm `docs/screenshots/overview.png`, `docs/screenshots/access.png` và output CLI thật từ `wardori scan . --format agent`)**:
Wardori là một binary Go duy nhất giúp đội ngũ kỹ thuật và AI coding agents xử lý bảo mật ứng dụng theo đúng nguyên lý gốc: không spam hàng nghìn cảnh báo trùng lặp, không bao giờ cho qua khi scanner gặp lỗi, và không tự sửa mù quáng không kiểm chứng.

Điểm nổi bật của **v0.4.0**:
- **AI Agent Loop hoàn chỉnh**: `wardori mcp` thuần stdlib qua stdio gồm **7 tool read-only** (bổ sung `wardori_verify`), định dạng `--format agent` tiết kiệm token, `wardori verify` và `wardori hook install` cho Claude Code, Cursor, Codex, Gemini CLI — không cần tài khoản hay quota.
- **Self-Verifying Auto-Fix**: nâng cấp dependency an toàn cho `npm`, `pnpm`, `yarn` (v1 & Berry), Go, `requirements.txt`, `pyproject.toml`, `poetry`, `uv`, kèm `--verify` / `verify_cmd` tự động rollback nếu test hoặc build fail.
- **Fail-Closed CI & Policy chặt chẽ**: `exit 2` khi scanner crash, `--policy-ref` chống PR tự hạ chuẩn, và `fail_on_reachable_only` tập trung vào lỗ hổng thực sự gọi tới.
- **Dashboard tối giản**: mở ngay trên máy không cần DB bằng `wardori serve --local`, hoặc tự host bằng Docker Compose với đầy đủ OIDC RBAC, Policy/Expiry Audit và MTTR/Noise trend.

**Giới hạn hiện tại (minh bạch)**: chưa có IDE extension, chưa có sync 2 chiều Jira/Linear, chủ động không làm DAST/CSPM (theo Anti-Roadmap), call-graph reachability mới hỗ trợ Go, và lockfile của Bun vẫn xử lý thủ công.

Rất mong nhận góp ý kỹ thuật, báo cáo false positive hoặc star từ cộng đồng builder Việt Nam!
- GitHub: https://github.com/Nguyenybin2015/wardori
- Docs & Demo: https://nguyenybin2015.github.io/wardori/

---

## Week 2 — Backlinks, Directories & Community Follow-up

### Awesome-list PR snippets

- **`awesome-selfhosted`** (Security / Vulnerability Scanning):
  `- [Wardori](https://nguyenybin2015.github.io/wardori/) - AI-native, fail-closed self-hosted AppSec scanner and minimal OIDC governance dashboard with zero-DB \`--local\` mode, 7 local MCP tools, and self-verifying auto-fix. ([Source Code](https://github.com/Nguyenybin2015/wardori)) \`Apache-2.0\` \`Go\``
- **`awesome-appsec`**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) - Apache-2.0 AI-native, fail-closed AppSec CLI and self-hosted dashboard with CVE/GHSA deduplication, explainable EPSS/KEV/reachability scoring, \`fail_on_reachable_only\`, and self-verifying auto-fix with rollback.`
- **`awesome-devsecops`**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) - Fail-closed AppSec engine (Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft) with \`exit 2\` crash safety, base-branch \`--policy-ref\`, \`verify_cmd\` rollback, and OIDC RBAC dashboard.`
- **`awesome-mcp-servers`**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) 🏠 - Pure-stdlib local stdio MCP server (\`wardori mcp\`) exposing 7 read-only AppSec tools (\`wardori_scan\`, \`wardori_diff\`, \`wardori_container_scan\`, \`wardori_explain\`, \`wardori_fix_plan\`, \`wardori_verify\`, \`wardori_tools_status\`) with no account or quota.`

### Agent Skills directories
- Skill file: `skills/wardori-security-scan/SKILL.md`
- MCP command: `wardori mcp` (stdio, zero-account, read-only, 7 tools)
- Hook command: `wardori hook install`

### Post-launch triage
- Monitor GitHub Issues (`.github/ISSUE_TEMPLATE/false_positive.yml`, `scanner_request.yml`) and Discussions (`Show and tell`, `Ideas / New Scanners`, `Q&A`) daily during Weeks 1–2 to respond quickly to false-positive reports and publish real `v0.4.0` benchmark runs in `README.md`.
