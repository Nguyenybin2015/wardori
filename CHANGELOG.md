# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com). Versions follow [Semantic Versioning](https://semver.org).

## Unreleased

### Added
- `wardori admit` and the MCP tool `wardori_admit` check packages before they are installed: invented names,
  lookalikes of popular packages, very new or unused ones, npm install scripts. A new `admit` section of
  `.wardori.yml` allows or denies names
- `wardori scan --receipt` writes an unsigned in-toto v1 coverage receipt of what was and was not checked, with the verdict
  `PASS`, `FAIL_FINDINGS` or `UNKNOWN_INCOMPLETE`. `wardori receipt verify` checks that it belongs to the files at hand.
  `wardori_scan` returns the verdict too, and SARIF output records where the scanned code came from
- `build_cmd` and `test_cmd` in `.wardori.yml`. The description of a fix pull request has a Remediation Evidence Block:
  the upgrades, the relock, the build, the tests and the rescan
- `scripts/benchmark-v060.sh` scans 12 pinned repositories and records what could not be checked, and
  `docs/demo/run-60s-demo.sh` runs a demo of the new checks
- `wardori hook install` also installs a Claude Code `PreToolUse` hook, which runs `wardori verify` before a
  `git commit` or `git push` and blocks it on findings, on an incomplete check and on its own failure.
  `--claude-code` installs the Claude Code hooks only
- `wardori hook uninstall --claude-code`
- `wardori doctor` checks the binary, the SHA-256 of the installed scanners and the hooks, and says how to repair them

### Security
- A scanner installed by `wardori tools install` is checked against its pinned SHA-256 before each use. A changed
  or removed one fails the scan and is not replaced by a copy on `PATH`. `WARDORI_STRICT_TOOLS=1` refuses copies
  on `PATH` altogether. An install without its cached archive has to be installed again

### Changed
- `wardori hook install` sets up Claude Code only where a `.claude` directory exists, unless you ask for it with
  `--claude-code` or `--target claude`
- The `PreToolUse` hook checks the repository that `git -C`, `cd` or `bash -c` point at
- `.claude/settings.json` is copied to `settings.json.wardori-backup-<time>` before it is changed, and keeps its permissions
- `wardori tools install` refuses a scanner without a pinned SHA-256 before it downloads anything
- `wardori fix --pr` and `--update --pr` need `build_cmd` and `test_cmd`, and publish only after a stable relock, a
  passing build and tests, and a complete rescan
- The GitHub Action fails closed: incomplete coverage ends the job with exit `2`, and `--no-fail` is ignored
- In `wardori_scan`, `incomplete` is also true when a part of the project was not covered, not only when a scanner failed

### Fixed
- JavaScript, TypeScript and Python code rules no longer treat a value as checked after a check that does not stop it,
  such as one that only logs. What they still miss is listed in [docs/coverage.md](docs/coverage.md)
- The git pre-commit hook passes on a failing exit code of `wardori`

## 0.6.0 - 2026-12-31

### Security
- `wardori verify` could run a command chosen by a stranger: a cloned repository may contain the files of another, bare
  repository, and git obeyed its config for whoever ran `verify` inside that directory. Such directories
  are now refused, also by `fix --pr` and by the search for secrets in earlier commits

### Added
- `wardori fix --format json` tells programs what was changed or, if nothing was, which step failed and the end of its output
- `wardori fix --verify-timeout`, for tests that need more than 5 minutes
- `wardori verify --fast` and `wardori hook install --fast` check the code of each changed file by itself, in seconds instead of
  minutes in large repositories. Flaws that involve more than one file are not found that way, and the report says so
- `--format agent` and `wardori_verify` tell for each finding its severity and whether it fails the policy or why it passes.
  Those that fail come first. `scan` and `verify` print how many open findings do not violate the policy, and why
- Releases contain an SBOM of the source and of the image, covered by `checksums.txt` and the build provenance
- A page that tells for each language [what is checked](docs/coverage.md) and what is only a suggestion. CI proves it on small
  projects with known flaws, with the real scanners and package managers

### Changed
- `wardori verify` runs only the code rules for the languages that a change touches

### Fixed
- `wardori verify` left out secrets in files with a backslash in their name
- `wardori fix --apply --verify` showed only what the tests wrote to stderr. The reason is often on stdout, as with `go test`
- `wardori fix --apply --verify` no longer applies upgrades when the project was edited while the tests ran: they tested other code

## 0.5.0 - 2026-12-29

### Added
- Native Windows support (`windows/amd64` and `windows/arm64` binaries): `install.ps1` PowerShell installer, Git Bash support in
  `install.sh`, SHA-256-verified `.zip` scanner downloads with companion DLL extraction and repair, cross-volume copy-and-remove
  fallback and Windows shell/`.cmd` shim handling in `wardori fix`, Git Bash-compatible pre-commit hooks, LF-safe MCP stdio framing,
  and Windows self-update (`wardori update`)
- AI triage: members can ask Claude whether an issue is likely a real problem, and get a reason and what to check first. It
  is a suggestion only and changes nothing. It uses your own Anthropic API key, sends the details and the code of that one issue, never
  leaked secrets, and has a daily limit. A feature flag, off at first; set it up under Settings, AI triage
- Automation rules: administrators can add rules under Settings, Automation to temporarily ignore matching issues (1 to 365
  days, never permanent, never KEV or working leaked keys, once per issue) or queue tickets for newly opened or reopened issues
  on a project's main branch. Rules are a feature flag, off at first, and do not change `wardori scan` exit codes in CI
- Used in your code: for a vulnerable npm or PyPI package that your code imports, the issue lists which of its functions and
  classes the code uses, in which file and line, and which of those the advisory mentions. "Copy for AI", `--format agent` and
  `wardori_explain` have it too. It changes no score and no gate, because public advisories do not say in a reliable way
  which function is vulnerable
- Weekly report: a Slack message with the number of open, new and fixed issues, once a week at a time you choose. It has
  numbers and a link only. An administrator turns it on under Settings, Feature flags; it starts off
- Download report: the overview saves a summary of the last 7, 30 or 90 days as an HTML file, with numbers for each
  severity and project, to send or print. It names no issues. It needs the flag "Export to CSV and HTML"
- Check leaked keys: `wardori scan . --check-keys` asks GitHub, GitLab, Slack, Stripe, npm, OpenAI and other services whether
  the keys it finds still work. A key that does gets 300 points more, a label and a filter. This sends each key to the service
  that issued it, so it is off until you ask for it: in the CLI and the GitHub Action per run, on the server under Settings,
  Feature flags. A repository cannot turn it on
- One pull request with dependency upgrades that stays up to date: `wardori fix --pr --update`, or `fix-pull-request: "true"` in
  the GitHub Action. Branches that somebody else changed are left alone, and a closed pull request is not opened again for
  the same upgrades
- Upgrades: a page that groups the open issues of dependencies and images by the upgrade that ends them. It
  picks the version as `wardori fix` does. "Copy for AI" there fits far more issues than on the Issues page
- Projects without a complete scan for 14 days are marked in the list and on their page, and counted on the overview. An
  administrator changes the number of days or turns this off under Settings, Feature flags
- Secrets in git history: `wardori scan . --with gitleaks-history` finds passwords and keys that were removed from the code but
  are still in an earlier commit. Each secret is reported once, with the oldest commit that has it. On the server an
  administrator turns it on under Settings, Feature flags; it starts off
- LDAP injection and XPath injection rules for Java, Python and JavaScript
- `wdr-js-nosql-where`: values joined into a MongoDB `$where` condition
- `wdr-java-random-session-value`, `wdr-py-random-session-value`: a session or cookie value from a predictable generator

### Changed
- Java rules follow parameter and header names, `ProcessBuilder.command`, arguments collected in a list and the
  environment of a command, and report `cookie.setSecure(false)`
- Python rules follow paths into `codecs.open` and `Path.open`, and Flask pages built with `+=`, and report every cookie
  set with `secure=False`

### Fixed
- Java rules missed code that writes a class name with its package, such as `new java.io.FileInputStream(name)` or a
  `jakarta.servlet.http.HttpServletRequest` parameter

## 0.4.5 - 2026-12-28

### Added
- Settings, Feature flags: administrators turn features on and off for their organisation: ways to start scans, what
  scans look for, reports from CI, ignoring issues, Copy for AI, the package list, trends and Slack messages. Everything stays
  on after an upgrade. The new fix deadlines and their Slack message start off
- Fix deadlines: days to fix by severity (7, 30, 90 and 180 unless changed), a "Fix by" column and an "Overdue" filter
- A Slack message, at most once a day, with the number of issues that passed their deadline
- Whoever ignores an issue names an owner who answers for it. The list of ignored issues shows the owner and the end date, and
  finds ignores that end in 30 days or never
- Export the list of issues, with its filters, to CSV or to one HTML file for people without access to the dashboard. The
  files have no code excerpts, and cells cannot run as formulas in a spreadsheet
- Create a ticket in Jira Cloud, GitHub Issues, GitLab or Redmine from an issue, or send it to a signed webhook. Off until
  an administrator turns it on. Tickets have no code, public repositories get none, and a lost answer does not lead to a
  second ticket
- `wdr-js-stored-code-injection`: text from the database passed to `eval`, `new Function` or `vm`

### Changed
- An issue that `.wardori.yml` ignores can no longer be ignored in the dashboard as well. Before, that replaced the policy

### Fixed
- Java projects failed to scan when a Maven repository limited requests (HTTP 429). Trivy now runs a second time with
  local files only, and the report warns that Java dependencies may be incomplete. `--strict` and `wardori verify` exit
  with 2 on it
- `wdr-py-template-injection` missed templates built from `request.url`, `request.path`, `request.base_url` or the text
  of an exception
- Copy for AI failed with "AI Markdown export is too large" for projects with many issues. It now copies the most urgent
  ones, up to 256 KB, and says how many of them it has. An issue has at most three references

## 0.4.4 - 2026-12-27

### Added
- `wdr-js-markdown-xss`: Markdown from a request or the database rendered with marked and sent without cleaning
- `wdr-js-markdown-unsafe-links`: a Markdown renderer that escapes HTML but lets `javascript:` links through
- `wdr-js-merge-prototype-pollution`: a request body passed to a recursive merge that follows `__proto__`
- `wdr-js-ssrf-lookup-skips-ip`: an address check in the `lookup` option, which Node does not call for an IP address
- `wdr-js-ipv4-mapped-gap`: a check for private addresses that misses `::ffff:7f00:1`
- `wdr-js-ipv6-bracket-gap`: a missing `g` flag that leaves a bracket on IPv6 addresses, so the check is skipped
- A [measurement of the Claude Code hook](docs/benchmarks.md#the-claude-code-hook), with tasks, attacks and scripts

### Changed
- The Claude Code hook sends Claude back once per turn. Before, it blocked until Claude Code gave up and the user got an
  empty reply. If the check still fails, it warns the user. Run `wardori hook install` again to update an installed hook
- Open redirects in JavaScript and Python are high instead of medium, so they now fail the build. The rules know many
  more checks: on NetBox and Healthchecks all 37 earlier findings are gone, because those addresses are checked
- `--format agent`, the hook and the MCP server give the full advice of Wardori's own rules, not the first sentence
- The advice for server-side request forgery explains how to connect to the address that was checked. Checking a name
  and then requesting it leaves DNS rebinding open

### Fixed
- JavaScript, Python and Ruby rules lost request data in `req.body && req.body.url`
- Flask redirects are reported when a check forgets tabs: browsers read `/<tab>/host` as `//host`
- `wdr-py-template-injection` reported templates that run in Jinja's `SandboxedEnvironment`
- SQL rules recognise names compared with a list one by one, in a loop, with `all`, `any`, `every`, `some`, `find` or
  `filter`, and conditions with `or`
- Path rules recognise `os.path.commonpath`, `path.relative` and `inside ? path : null`
- JavaScript rules did not recognise `if (!allowed.includes(x)) return ...;` without braces
- JavaScript rules lost request data in `await check(url)` and in `await Promise.all(urls.map(async ...))`
- Python rules reported `"?" * len(ids)` as SQL injection
- SQL rules recognise names checked in an earlier loop over the same rows. Redirect and path rules recognise longer
  conditions, compiled patterns and results kept in a variable
- Data flow between files gets 300 seconds per rule instead of 60. Three rules ran out of time on Directus, which now
  takes about 20% longer and has 16 more findings, most of them false or harmless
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
