# Wardori v0.4.0 Launch Kit

Engineering-first drafts for launching Wardori `v0.4.0` using real CLI text output
and static dashboard screenshots (no video, no Show HN). Keep every claim grounded
in the repository, and leave the limits section intact — security engineers trust
honest scope boundaries.

## What's new in v0.4.0

- **AI Agent Verification Loop**: `wardori verify` (fast fail-closed check on git-changed files), `--format agent` (token-minimal JSON output), `wardori hook install` (non-destructive setup for git pre-commit, Claude Code `Stop` hook, and Cursor rule), and `wardori_verify` as the 7th local stdio MCP tool.
- **Self-Verifying Auto-Fix**: `wardori fix . --apply --verify` runs `verify_cmd` from `.wardori.yml` (or `--verify-cmd`) after applying lockfile upgrades (`npm`, `pnpm`, `yarn`, Go, `requirements.txt`, `pyproject.toml`, `poetry`, `uv`) and rolls back all modified files atomically if tests fail.
- **Noise Reduction & Reachability Gating**: `NoiseSummary` in CLI tables and PR comments (`raw -> actionable` separating proven `unreachable`, `unverified reachability`, `deduplicated`, `low-risk/no-fix`, and `ignored`), plus `fail_on_reachable_only: true` in `.wardori.yml`.
- **Zero-DB Local Mode & Self-Update**: `wardori serve --local` opens the dashboard in RAM with no PostgreSQL or Docker, and `wardori update` verifies SHA-256 against `checksums.txt`.

## Honest limits today

- No IDE extension yet.
- No two-way Jira/Linear sync (deliberately out of scope — see Anti-Roadmap).
- No DAST or cloud posture (CSPM) scanning.
- Call-graph reachability is Go-only (`govulncheck`); JS/TS and Python use import-level reachability, other languages report `unknown`.
- Auto-fix covers `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, Go modules, `requirements.txt`, `pyproject.toml`, `poetry.lock`, and `uv.lock` — Bun lockfiles (`bun.lock`/`bun.lockb`) remain manual.

---

## Week 1 — Global & Vietnamese Launch (space posts 1–2 days apart)

### 1. Reddit

Attach 1–2 real screenshots (`docs/screenshots/overview.png`, `docs/screenshots/access.png`) plus real CLI output from `wardori scan .` and `wardori verify --format agent`.

#### `r/devsecops` & `r/netsec`
**Title**: Wardori v0.4.0 (Apache-2.0) – Fail-closed AppSec for CI & AI coding agents: `wardori verify`, 7 local MCP tools, and test-verified auto-fix rollback

**Body**:
Two things still break developer trust in AppSec: (1) a scanner crashes or skips an unlocked manifest and CI quietly turns green, and (2) AI coding agents introduce or fix code at high speed while cloud security APIs meter every scan and drown context windows in raw SARIF/JSON.

**Wardori v0.4.0** (Apache-2.0, single Go binary) focuses on three invariants:
- **Fail-closed CI & base-branch policy protection**: `exit 0` clean, `exit 1` policy violated, `exit 2` scanner crash or incomplete coverage (`--strict`), plus `--policy-ref` so a PR cannot weaken `.wardori.yml`.
- **Closed loop for Claude Code / Cursor / Codex / Gemini CLI**: 7 local read-only stdio MCP tools (`wardori_scan`, `wardori_diff`, `wardori_container_scan`, `wardori_explain`, `wardori_fix_plan`, `wardori_verify`, `wardori_tools_status`), token-minimal `--format agent` output, and `wardori hook install` (git pre-commit, Claude Code `Stop` hook, Cursor rule) with zero account or scan quota.
- **Noise reduction & self-verifying fixes**: cross-scanner CVE/GHSA deduplication, transparent 0–1000 scoring (CVSS, EPSS, CISA KEV, fixability, reachability), `fail_on_reachable_only`, and `wardori fix . --apply --verify` which runs your `verify_cmd` and atomically rolls back lockfiles if tests fail.

Honest limits: no DAST/CSPM, no IDE extension, Go-only call-graph reachability (import-level for JS/TS and Python), and Bun lockfiles stay manual.

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

#### `r/selfhosted`
**Title**: Wardori v0.4.0 (Apache-2.0) – Self-hosted AppSec scanner & dashboard with OIDC SSO (no Pro paywall) and zero-DB `--local` mode

**Body**:
I built **Wardori** for teams and homelabs that want dependency, SAST, container, IaC, secret, and licence scanning without sending code to a vendor cloud — and without hitting an SSO paywall.

What's practical for self-hosters in `v0.4.0`:
- **Try it without Postgres**: `wardori serve --local` opens the read-only web dashboard in memory straight from a local scan or JSON report.
- **Single Compose stack for teams**: multi-arch `ghcr.io/nguyenybin2015/wardori:v0.4.0` (`linux/amd64`, `linux/arm64`, Cosign-signed + SLSA provenance) + PostgreSQL.
- **Included in Apache-2.0**: OIDC SSO (Google Workspace, Entra ID, Okta, Keycloak), group sync, per-project/environment RBAC, audit logs, daily scheduled rescans, and Slack alerts.
- **Built-in updates**: `wardori update` verifies SHA-256 against `checksums.txt` before atomically replacing the binary.

Honest limits: no IDE plugin, no DAST/CSPM, Go-only call-graph reachability, and Bun lockfiles stay manual.

*(Attach `docs/screenshots/overview.png` and `docs/screenshots/access.png`)*

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

#### `r/golang`
**Title**: Wardori v0.4.0 – Apache-2.0 AppSec CLI & dashboard in Go (pure-stdlib stdio MCP, 7 direct deps, atomic rollback on failed `verify_cmd`)

**Body**:
Sharing `v0.4.0` of **Wardori** — a single Go binary (CLI + embedded web server/worker) that runs OSS scanners in parallel, deduplicates by CVE/GHSA alias, enriches with EPSS/CISA KEV and `govulncheck` reachability, and serves a dashboard backed by PostgreSQL (`pgx/v5`) or in-memory (`wardori serve --local`).

Go-specific engineering notes in `v0.4.0`:
- **Minimal dependency tree**: `go.mod` has 7 direct dependencies (`cobra`, `pgx/v5`, `go-oidc/v3`, `oauth2`, `x/crypto`, `x/mod`, `yaml.v3`).
- **Pure-stdlib stdio MCP (`internal/mcp`)**: newline-delimited JSON-RPC 2.0 with a 16 MiB frame cap serving 7 read-only tools including `wardori_verify`, plus token-minimal `--format agent` output.
- **Atomic verified rollback (`internal/fix/verify.go`)**: snapshots target manifests/lockfiles (rejecting symlinks and path traversal), runs `verify_cmd` with a strict `allowedEnv` allowlist, and atomically restores every modified file on non-zero exit.
- **Fail-closed CI**: `exit 0` clean, `exit 1` policy violated, `exit 2` incomplete/scanner error, and the repo self-scans in CI with `--strict`.

Repo: https://github.com/Nguyenybin2015/wardori
Website & docs: https://nguyenybin2015.github.io/wardori/

---

### 2. Dev.to & Hashnode Technical Articles

#### Article 1 — Closing the AI coding agent security loop locally with `wardori mcp` & `wardori verify`
```yaml
title: "Closing the AI coding agent security loop locally: fail-closed verification without cloud scan quotas"
tags: security, mcp, opensource, devsecops
canonical_url: https://nguyenybin2015.github.io/wardori/
```

**Outline & key points**:
1. **Why cloud-metered AppSec breaks agentic workflows**: agents scan repeatedly after edits; per-seat/credit limits punish fast iteration and push uncommitted code off-machine.
2. **Real run on a public repository**: show raw scanner counts vs. Wardori's deduplicated, reachable `NoiseSummary` and compact `--format agent` JSON.
3. **The closed loop in `v0.4.0`**: `wardori mcp` (7 local read-only stdio tools including `wardori_verify`), `wardori hook install` (git pre-commit, Claude Code `Stop` hook, Cursor `.mdc` rule), and `wardori fix . --apply --verify` with atomic rollback when tests fail.
4. **Honest trade-offs vs Snyk & Aikido**: where hosted platforms win (IDE plugins, DAST/CSPM, private research feeds) vs. where Wardori wins (Apache-2.0, zero quota, fail-closed `exit 2`, local stdio MCP).

#### Article 2 — Self-hosted AppSec without the SSO paywall: Wardori v0.4.0 vs DefectDojo OSS
```yaml
title: "Self-hosted AppSec without the SSO paywall: Wardori v0.4.0 vs DefectDojo OSS"
tags: selfhosted, security, devsecops, golang
canonical_url: https://nguyenybin2015.github.io/wardori/
```

**Outline & key points**:
1. **Two different jobs**: DefectDojo OSS is a mature 500-tool SecOps hub (no built-in scanning; OIDC SSO and EPSS/KEV sit in Pro). Wardori is a developer-and-agent-first fail-closed scanner + minimal governance dashboard.
2. **Two deployment modes**: `wardori serve --local` (zero Postgres/Docker) and single Docker Compose stack with PostgreSQL + OIDC SSO + RBAC included in Apache-2.0.
3. **Fail-closed invariants**: `exit 2` on scanner crashes or `--strict` gaps, `--policy-ref` base-branch protection, `fail_on_reachable_only`, and atomic rollback in `wardori fix --apply --verify`.
4. **Honest limits & Anti-Roadmap**: why Wardori deliberately skips 500-tool ingestion, DAST/CSPM, and Jira 2-way sync.

---

### 3. Cộng đồng Việt Nam (Viblo & Unikorn)

#### Viblo — Bài 1
**Tiêu đề**: Khép kín vòng lặp bảo mật cho Claude Code & Cursor bằng `wardori mcp` và `wardori verify` — chạy 100% cục bộ, không giới hạn quota

**Tags**: `DevSecOps`, `Security`, `Open Source`, `AI`, `MCP`

**Nội dung chính**:
- Vấn đề thực tế: AI coding agent viết và sửa code liên tục; dùng scanner cloud theo seat/credit vừa tốn quota vừa đẩy mã nguồn chưa commit lên máy chủ bên thứ ba.
- Giải pháp trong **Wardori v0.4.0** (Apache-2.0, viết bằng Go): `wardori mcp` gồm 7 tool read-only qua stdio (kèm `wardori_verify`), output siêu gọn `--format agent`, và cài hook tự động bằng một lệnh `wardori hook install` (git pre-commit, Claude Code `Stop` hook, Cursor rule).
- Tự động vá dependency có kiểm chứng: `wardori fix . --apply --verify` chạy test qua `verify_cmd` và tự động rollback nguyên tử nếu test lỗi.
- Đính kèm output CLI thật (`NoiseSummary` + `--format agent`) và mục giới hạn trung thực.
- Repo: https://github.com/Nguyenybin2015/wardori | Docs: https://nguyenybin2015.github.io/wardori/

#### Viblo — Bài 2
**Tiêu đề**: Tự host AppSec không bị khóa OIDC SSO và EPSS/KEV: So sánh kiến trúc Wardori v0.4.0 và DefectDojo OSS

**Tags**: `Self-Hosted`, `AppSec`, `DevSecOps`, `Golang`, `Docker`

**Nội dung chính**:
- Phân biệt rõ bài toán: DefectDojo OSS quản lý backlog từ 500+ tool nhưng không tự quét và khóa OIDC SSO/EPSS ở bản Pro; Wardori tập trung chạy quét fail-closed + dashboard quản trị tối giản.
- Hai chế độ triển khai: `wardori serve --local` (không cần Postgres/Docker) và Docker Compose có sẵn OIDC SSO, RBAC, audit log và MTTR trong Apache-2.0.
- Cơ chế an toàn CI (`exit 0/1/2`, `--strict`, `--policy-ref`, `fail_on_reachable_only`) và bảng so sánh thẳng thắn điểm mạnh/yếu của hai công cụ.

#### Unikorn — Ra mắt Wardori v0.4.0
**Tên sản phẩm**: Wardori (`v0.4.0`)
**Tagline**: Công cụ bảo mật AppSec mã nguồn mở (Apache-2.0) chạy cục bộ cho Claude Code, Cursor và CI — không cần tài khoản, không giới hạn lượt quét.

**Mô tả ngắn (đính kèm ảnh dashboard + output CLI thật)**:
Khi dùng Cursor hoặc Claude Code để ship nhanh, rất dễ vô tình lộ secret hoặc kéo nhầm gói thư viện dính CVE. **Wardori v0.4.0** là một binary Go duy nhất chạy hoàn toàn trên máy bạn (hoặc tự host cho team), gộp trùng cảnh báo và chấm điểm minh bạch 0–1000 dựa trên rủi ro khai thác thực tế.

Điểm nổi bật trong **v0.4.0**:
- **Khép vòng lặp cho AI Agent**: `wardori mcp` (7 tool read-only qua stdio, không gửi code lên cloud), `wardori verify` chỉ kiểm tra file vừa sửa với output gọn `--format agent`, và `wardori hook install` gắn nhanh cho git, Claude Code và Cursor.
- **Tự sửa dependency có kiểm chứng**: `wardori fix . --apply --verify` hỗ trợ `npm`, `pnpm`, `yarn`, Go, `requirements.txt`, `pyproject.toml`, `poetry`, `uv` — tự rollback toàn bộ nếu lệnh test (`verify_cmd`) bị lỗi.
- **Không cần dựng server để xem dashboard**: `wardori serve --local` mở ngay giao diện web từ RAM; khi dùng cho team mới cần Docker Compose + Postgres (đã bao gồm sẵn OIDC SSO và phân quyền RBAC).

**Giới hạn hiện tại (nói thẳng)**: chưa có IDE extension, chưa hỗ trợ DAST/CSPM, call-graph reachability mới hỗ trợ Go (JS/TS và Python ở mức import), và lockfile của Bun vẫn cần nâng cấp thủ công.

- GitHub: https://github.com/Nguyenybin2015/wardori
- Docs: https://nguyenybin2015.github.io/wardori/

---

## Week 2 — Backlinks, Directories & Community Follow-up

### Awesome-list & MCP directory snippets

- **`awesome-mcp-servers` / Smithery / Glama / PulseMCP**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) 🏠 - Local, zero-account AppSec MCP server (SCA, SAST, secrets, IaC, containers) with 7 read-only stdio tools including diff-only \`wardori_verify\` and read-only fix plans — no API key or cloud upload.`
- **`awesome-selfhosted`** (Security / Vulnerability Scanning):
  `- [Wardori](https://nguyenybin2015.github.io/wardori/) - Self-hosted, fail-closed application security scanner and minimal dashboard with EPSS/KEV ranking, OIDC SSO, local AI agent MCP, and zero-DB \`--local\` mode. ([Source Code](https://github.com/Nguyenybin2015/wardori)) \`Apache-2.0\` \`Go\``
- **`awesome-appsec`**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) - Apache-2.0 fail-closed AppSec CLI and self-hosted dashboard with alias deduplication, explainable EPSS/KEV/reachability scoring, 7 local MCP tools, and test-verified auto-fix rollback.`
- **`awesome-devsecops`**:
  `- [Wardori](https://github.com/Nguyenybin2015/wardori) - Fail-closed AppSec CLI and CI gate (\`exit 2\` on scanner crashes, \`--policy-ref\`, \`fail_on_reachable_only\`, test-verified dependency rollback) with self-hosted OIDC dashboard.`

### Post-launch triage
- Monitor GitHub Issues (`.github/ISSUE_TEMPLATE/false_positive.yml`, `scanner_request.yml`) and Discussions daily during Weeks 1–2 to respond quickly to false-positive reports.
