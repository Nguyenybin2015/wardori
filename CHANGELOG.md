# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com). Versions follow [Semantic Versioning](https://semver.org).

## 0.4.0 - 2026-12-27

### Added
- `wardori verify` command for fast, fail-closed verification of git-changed files (defaults to reading `.wardori.yml` from `--base` / `HEAD` so uncommitted edits cannot relax the gate)
- `wardori_verify` as the 7th local read-only stdio MCP tool in `wardori mcp`
- `--format agent` compact JSON renderer with `incomplete: true` on scanner failures and coverage gaps (including missing lockfiles)
- `wardori hook install` for non-destructive setup of git `pre-commit`, Claude Code `Stop` hook (with exit `1 -> 2` blocking adapter), and Cursor `.mdc` rule, hardened against `--base` command injection and symlink bypasses
- `fail_on_reachable_only` and `verify_cmd` policy options in `.wardori.yml`, plus `--verify` / `--verify-cmd` rollback support on `wardori fix --apply`
- `NoiseSummary` breakdown in CLI output and PR comments

### Fixed
- `internal/reach`: treat `//go:build ignore` and `// +build ignore` as unsatisfiable in `constraintCanHold` so ignored cgo files do not suppress `not_called` results during `--deep` analysis
- `internal/reach`: match `govulncheck` `related` vulnerability IDs to detect `called` status (fail-closed) without marking `related`-only matches as `not_called`
- `internal/policy`: `fail_on_reachable_only` now skips only proven `not_called` / `not_imported` SCA findings (`unknown` fails closed), and CISA KEV findings fail regardless of `fail_on` severity threshold (unless ignored or `fail_on: none`)
- `cmd/wardori`: fail closed with exit code `2` on missing lockfiles in both 0-change and code-only `wardori verify` runs
- `internal/fix`: add `--policy-ref` trust guard and refuse unsafe rollback deletion

## 0.3.0 - 2026-12-26

### Added
- Fail-closed auto-fix support for `pnpm`, `yarn`, `poetry`, and `uv`
- `wardori_diff` and `wardori_container_scan` local MCP tools
- Zero-database local dashboard mode (`wardori serve --local`)
- Checksum-verified `wardori update` self-update command

### Fixed
- `wardori_fix_plan` MCP tool now fails closed to `Manual` when an ecosystem CLI is missing

## 0.2.0 - 2026-12-25

### Added
- Prebuilt multi-arch server image at `ghcr.io/nguyenybin2015/wardori` (linux/amd64 and linux/arm64), signed
  with Cosign and covered by a build provenance attestation; release archives are attested too
- `docker compose up -d` now pulls the prebuilt image instead of building it; pin a release with
  `WARDORI_VERSION` in `.env`, or build from source with `docker-compose.override.yml.example`

## 0.1.0 - 2026-12-25

First public version.

- Scans of dependencies, code, containers, infrastructure, secrets and licences, merged into one ranked list
- SBOM, upgrade plans, pull requests and pull request comments
- Dashboard with single sign-on, access by project and environment, and scan keys for one project
- GitHub Action and GitLab template
