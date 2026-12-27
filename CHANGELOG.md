# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com). Versions follow [Semantic Versioning](https://semver.org).

## 0.4.4 - 2026-12-27

### Added
- `wdr-js-markdown-xss`: Markdown from a request or the database rendered with marked and sent without cleaning
- `wdr-js-merge-prototype-pollution`: a request body passed to a recursive merge that follows `__proto__`
- A [measurement of the Claude Code hook](docs/benchmarks.md#the-claude-code-hook) on 24 tasks, with scripts

### Changed
- The Claude Code hook sends Claude back once per turn. Before, it blocked until Claude Code gave up and the user got an
  empty reply. If the check still fails, it warns the user. Run `wardori hook install` again to update an installed hook

### Fixed
- `wdr-py-template-injection` reported templates that run in Jinja's `SandboxedEnvironment`
- `wdr-py-sql-injection` did not recognise column names checked with `x not in A or y not in B`, or by comparing all
  keys of an object with a list
- JavaScript rules did not recognise `if (!allowed.includes(x)) return ...;` without braces
- The release workflow downloads a fixed version of `mcp-publisher` and checks its checksum

## 0.4.3 - 2026-12-27

### Changed
- Code and infrastructure findings in test code no longer fail the build. They are still reported, marked as test
  code, with half the score. The same goes for a finding in shipped code when Wardori only finds a path to it
  through a test. Secrets and dependencies in test code still fail. Set `fail_on_tests: true` in `.wardori.yml` for
  the old behaviour
- Reports say how many packages to upgrade, not only how many findings an upgrade fixes

### Fixed
- `wdr-go-sql-injection` took the context argument of `db.Exec(ctx, "...", id)` for the statement
- `wdr-js-nosql-injection` reported calls to services and repositories, which are not MongoDB collections

## 0.4.1 - 2026-12-27

### Fixed
- `wardori fix --apply --verify` tested npm, pnpm, yarn and Python upgrades with the versions that were already
  installed. It now installs the upgraded lockfile in a temporary copy of the project, runs `verify_cmd` there and
  writes the manifests and lockfiles back only if it passes. Files that `verify_cmd` creates stay in the copy
- `wardori verify` compared with `HEAD`, so committing a change, or a relaxed `.wardori.yml`, hid it. The default is
  now the commit where the branch left the default branch (`origin/HEAD`, else `main` or `master`). A note says so
  when there is no such branch and commits cannot be checked
- The git hook checked the working tree instead of what is being committed. It now runs `wardori verify --staged`;
  run `wardori hook install` again to update an installed hook
- `wardori verify` missed a finding in an unchanged file that the change caused, such as new user input reaching an
  old function. It now scans the base commit as well when there are code or infrastructure findings elsewhere
- The Claude Code hook printed the findings where Claude does not read them. It also blocked again and again when a
  scan could not finish; now it blocks once. `wardori hook install` updates the hook that 0.4.0 installed
- `--deep` never marked CVE-2023-44487 (HTTP/2 rapid reset) as called: govulncheck does not report the `related`
  ids that 0.4.0 looked for. They now come from OSV-Scanner
- The example score on the website is now the one that Wardori gives
- 0.3.0 and 0.4.0 have no container image because the arm64 build never finished. Each platform is now built on
  its own hardware, and a release is published only after its image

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
