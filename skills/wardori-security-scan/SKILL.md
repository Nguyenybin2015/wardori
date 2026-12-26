---
name: wardori-security-scan
description: Scan a repository or container image for security problems with Wardori — vulnerable dependencies, code flaws (SAST), infrastructure misconfiguration, leaked secrets and licence issues — merged into one ranked list. Use when the user asks for a security scan, vulnerability check, secret check, SBOM, or to fix/upgrade vulnerable dependencies. No account or API key needed. Linux and macOS.
---

# Wardori security scan

Wardori runs proven open source scanners (Trivy, OSV-Scanner, Opengrep,
Gitleaks, Syft), merges their results without duplicates, and ranks each
finding with a priority `score` from 0 to 1000 (CVSS, EPSS, CISA KEV, fix
availability, reachability). It is self-hosted and needs no account or API
key.

## Install

If `wardori` is not on PATH (Linux and macOS; on Windows use WSL2):

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
```

This installs `wardori` to `~/.local/bin` plus the pinned, SHA-256-verified
scanners. If the binary exists but scanners are missing, run
`wardori tools install`. The first scan downloads vulnerability data
(about 2 GB unpacked) and is slower than later ones.

## Scan

```bash
wardori scan . -o json=wardori-report.json
```

Useful variants, all real flags:

- `wardori scan . --only secret` — leaked passwords and keys only; fast.
  Other kinds: `sca`, `code`, `iac` (comma-separated, e.g. `--only sca,code`).
- `wardori scan . -o html=report.html` — a report a human can open in a
  browser. Other file formats: `json`, `sarif`, `markdown`, `table`.
- `wardori scan . -f json` — JSON on stdout instead of a file.
- `wardori scan . --baseline old.json` — only findings new since that JSON
  report can fail the scan.
- `wardori scan . --strict` — also fail when something could not be checked
  (for example a `package.json` without a lockfile).
- `wardori scan . --untrusted` — for code you do not trust: never contact
  hosts named by the scanned code. Always use this for third-party or
  freshly cloned repositories.
- `wardori scan . --offline` — no network; needs databases from an earlier
  online scan and `wardori tools update-db .`.
- `wardori container <image>` — scan a container image instead of a directory.
- `wardori sbom . -o sbom.json` — software bill of materials.
- `wardori init` — write a starter `.wardori.yml` policy.

## Exit codes — read them correctly

- `0` — every scanner finished and nothing breaks the policy.
- `1` — findings violate the policy (default: high severity and above).
- `2` — a scanner failed, or with `--strict` something could not be checked.
  **Never report exit 2 as "clean".** Say what failed; the report's
  `scanners` list names each scanner's `status` and `error`, and `WARNING`
  lines name what was not checked.

## Read the JSON report

Top level: `findings`, `scanners`, `packages`, `project`, `commit`.
Each finding has `kind` (`sca`, `code`, `container`, `iac`, `secret`,
`license`), `ruleId` (CVE when known), `severity`, `score` (0–1000, higher
is more urgent), `title`, `location` (`file`, `startLine`), and for
dependencies a `package` with `name`, `version` and `fixedVersion` when a
fix exists. `reachability` is one of `called`, `imported`, `not_imported`,
`not_called`, `unknown`. Secret values are always redacted; never try to
recover or print them.

Summarise for the user by score: what to fix first, what is known-exploited
(`kev: true`), and what could not be checked.

## Fix

```bash
wardori fix .            # show the upgrade plan; changes nothing
wardori fix . --from wardori-report.json   # plan from an existing report
```

`wardori fix . --apply` edits manifests and lockfiles (npm, Go modules,
pinned `requirements.txt`) and `wardori fix . --pr` opens a pull request.
**Do not run `--apply` or `--pr`, and do not edit code to fix findings,
unless the user asks.** Show the plan first, then let the user choose.
After applying fixes, re-run the scan and the project's tests.

## Local MCP server (`wardori mcp`)

If your agent supports Model Context Protocol (MCP) over stdio, configure
`wardori mcp` (read-only, local, no account or quota) to call six tools
directly:

- `wardori_scan` — scan a directory (supports `only`, `offline`, `untrusted`, `deep`, `limit`).
- `wardori_diff` — diff a baseline JSON report against a head report or live scan to focus only on new PR findings.
- `wardori_container_scan` — scan a container image reference directly.
- `wardori_explain` — inspect a finding by `rule_id` or `fingerprint`.
- `wardori_fix_plan` — compute a read-only dependency upgrade plan.
- `wardori_tools_status` — check installed and pinned scanners.

## Safety rules

- Do not send scan reports or secret findings to external services.
- Do not weaken `.wardori.yml` policy to make a scan pass; if a finding is a
  false positive, say so and let the user decide on an ignore rule.
- A clean scan is not proof of safety: secrets are searched in current
  files only (not git history), and dependencies without a lockfile are
  reported as unchecked, not verified.
