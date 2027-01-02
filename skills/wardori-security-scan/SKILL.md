---
name: wardori-security-scan
description: Scan a repository or container image for security problems with Wardori — vulnerable dependencies, code flaws (SAST), infrastructure misconfiguration, leaked secrets and licence issues — merged into one ranked list, with fail-closed verification and self-verifying auto-fix. Use when the user asks for a security scan, vulnerability check, secret check, SBOM, fix verification, or to fix/upgrade vulnerable dependencies. No account or API key needed. Linux, macOS and Windows.
---

# Wardori security scan

Wardori is AI-native, fail-closed AppSec. It runs proven open source scanners
(Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft), merges their results without
duplicates, ranks each finding with an explainable priority `score` from 0 to
1000 (CVSS, EPSS, CISA KEV, fix availability, reachability), and verifies fixes
before they stick. It runs locally with no account, API key, or scan quota.

## Install

If `wardori` is not on PATH (Linux and macOS; on Windows run
`irm https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.ps1 | iex`
in PowerShell):

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
```

This installs `wardori` to `~/.local/bin` plus the pinned, SHA-256-verified
scanners. If the binary exists but scanners are missing, run
`wardori tools install`. Upgrade anytime with `wardori update`. The first scan
downloads vulnerability data (about 2 GB unpacked) and is slower than later
runs.

## Scan

Prefer compact `--format agent` when reading output into an LLM context window,
or save structured JSON for diffing and verification:

```bash
wardori scan . --format agent
wardori scan . -o json=wardori-report.json
```

In `--format agent`, `gate` is `fails` for findings that break the policy and
`passes: <reason>` for the others. Fix the first group, and mention the second.

Useful variants:

- `wardori scan . --only secret` — leaked passwords and keys only; fast.
  Other kinds: `sca`, `code`, `iac`, `license` (comma-separated, e.g. `--only sca,code`).
- `wardori scan . -o html=report.html` — standalone browser report. Other file
  formats: `json`, `sarif`, `markdown`, `table`, `agent`.
- `wardori scan . -f json` — JSON on stdout instead of a file.
- `wardori scan . --baseline old.json` — only findings new since that JSON
  report can fail the scan.
- `wardori scan . --strict` — also exit `2` when something could not be checked
  (for example a `package.json` without a lockfile).
- `wardori scan . --untrusted` — for code you do not trust: never contact
  hosts named by the scanned code. Always use this for third-party or freshly
  cloned repositories.
- `wardori scan . --offline` — no network; requires databases from an earlier
  online scan and `wardori tools update-db .`.
- `wardori container <image>` — scan a container image instead of a directory.
- `wardori sbom . -o sbom.json` — CycloneDX / SPDX software bill of materials.
- `wardori serve --local` — open the read-only web dashboard in memory with no database.
- `wardori hook install` — wire Wardori into local AI coding agent hooks.
- `wardori init` — write a starter `.wardori.yml` policy.

## Exit codes — read them fail-closed

- `0` — every scanner finished and nothing breaks the policy.
- `1` — findings violate the policy (default: high severity and above).
- `2` — a scanner failed, or with `--strict` something could not be checked.
  **Never report exit 2 as "clean".** State exactly what failed; the report's
  `scanners` list names each scanner's `status` and `error`, and `WARNING`
  lines name what was not checked.

## Read the report

Top-level JSON keys: `findings`, `scanners`, `packages`, `project`, `commit`.
Each finding has `kind` (`sca`, `code`, `container`, `iac`, `secret`,
`license`), `ruleId` (CVE when known), `severity`, `score` (0–1000, higher is
more urgent), `title`, `location` (`file`, `startLine`), and for dependencies
a `package` with `name`, `version`, and `fixedVersion` when a fix exists.
`reachability` is one of `called`, `imported`, `not_imported`, `not_called`, or
`unknown`. Secret values are always redacted; never try to recover or print
them.

Summarise for the user by score: what to fix first, what is known-exploited
(`kev: true`), what is reachable, and what could not be checked.

## Fix & Verify

```bash
wardori fix .                              # show the upgrade plan; changes nothing
wardori fix . --from wardori-report.json   # plan from an existing report
wardori verify --baseline before.json .    # verify patched findings are gone with no regressions
```

`wardori fix . --apply` edits manifests and lockfiles across `npm`
(`package-lock.json`), `pnpm` (`pnpm-lock.yaml`), `yarn` (`yarn.lock` Classic
v1 & Berry v2+), Go modules, pinned `requirements.txt`, `pyproject.toml`,
`poetry.lock`, and `uv.lock` (failing closed to `Manual` if the ecosystem CLI
is missing; Bun lockfiles remain manual). Adding `--verify` installs
the upgrades in a temporary copy, runs `verify_cmd` from `.wardori.yml` there
and edits the project only if it passes. Install the dependencies afterwards. `--verify` (and `--verify-cmd` to override `verify_cmd`) is supported
only with `--apply` (for example `wardori fix . --apply --verify`), not with
`--pr`.

**Do not run `--apply` or `--pr`, and do not edit code to fix findings, unless
the user asks.** Show the plan first, let the user choose, and always run
`wardori verify` (or `wardori_verify`) plus the project's tests after applying
an approved fix.

## Local MCP server (`wardori mcp`)

If your agent supports Model Context Protocol (MCP) over stdio, configure
`wardori mcp` (read-only, local, no account or quota) to call **8 tools**
directly:

- `wardori_scan` — scan a directory (`only`, `offline`, `untrusted`, `deep`, `limit`).
- `wardori_diff` — diff a baseline JSON report against a head report or live scan to focus only on new PR findings.
- `wardori_container_scan` — scan a container image reference directly.
- `wardori_explain` — inspect a finding by `rule_id` or `fingerprint`.
- `wardori_fix_plan` — compute a read-only dependency upgrade plan (fails closed when ecosystem CLI is missing).
- `wardori_verify` — re-scan patched code/dependencies to verify findings are resolved without regressions or scanner errors.
- `wardori_admit` — check new packages **before** installing them; do not install on `BLOCK` or `UNKNOWN`, ask the user on `WARN`.
- `wardori_tools_status` — check installed and SHA-256-pinned scanners.

## Safety rules

- Do not send scan reports or secret findings to external services.
- Do not weaken `.wardori.yml` policy to make a scan pass; if a finding is a
  false positive, say so and let the user decide on an expiring ignore rule.
- Never claim a fix succeeded without running `wardori verify` (or `wardori_verify`)
  and checking that exit code is `0` (or the target finding is absent with zero
  scanner errors).
- A clean scan is not proof of absolute safety: secrets are searched in current
  files only (and in git history only with `--with gitleaks-history`), and dependencies without a lockfile are
  reported as unchecked, not verified.
