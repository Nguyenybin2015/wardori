# Configuration

Settings are environment variables. With Docker Compose they go in `.env`; run `docker compose up -d` after a change.

## Server

| Variable | Default | Meaning |
|---|---|---|
| `POSTGRES_PASSWORD` | required | Compose only. Letters and digits: it becomes part of a URL. |
| `WARDORI_DATABASE_URL` | required | PostgreSQL address. Compose sets it. |
| `WARDORI_ADDR` | `127.0.0.1:8686` | Address to listen on |
| `WARDORI_PUBLIC_URL` | `http://localhost:8686` | Address people open. `https` turns on Secure cookies. |
| `WARDORI_SECRET_KEY` | | 32 bytes in base64. Encrypts the SSO client secret and the tokens of Jira, GitLab, Redmine and the webhook for tickets, and the API key for AI triage; all need it. |
| `WARDORI_ALLOW_PRIVATE_SSO` | | `1`: the identity provider may have a private address |
| `WARDORI_TRUSTED_PROXIES` | | Reverse proxies as CIDRs, separated by commas |
| `WARDORI_GIT_TOKEN` | | Read-only token to clone private repositories |
| `WARDORI_GIT_TOKEN_HOST` | `github.com` | The only host that gets this token |
| `WARDORI_GIT_TOKEN_ORG` | `default` | The only organisation that may use it |
| `WARDORI_ALLOW_PRIVATE_GIT` | | `1`: repositories may be on private addresses. Members can then make the server connect to your network. |
| `WARDORI_ISSUES_TOKEN` | | Token that opens GitHub issues, for the same host and organisation as `WARDORI_GIT_TOKEN`. Never the same token: this one can write. |
| `WARDORI_ALLOW_PRIVATE_TICKETS` | | `1`: Jira, GitHub Enterprise, GitLab, Redmine and the webhook for tickets may be on private addresses. Administrators can then make the server connect to your network. |
| `WARDORI_GITHUB_WEBHOOK_SECRET` | | Turns on `POST /api/webhooks/github`. One secret for the whole server. |
| `WARDORI_SLACK_WEBHOOK` | | Announces new findings, and overdue ones when an organisation turns that on. One address for the whole server. |
| `WARDORI_ALLOW_PRIVATE_SLACK` | | `1`: allow `WARDORI_SLACK_WEBHOOK` to use `http://` or target a private network address (such as an internal relay). |

## Command line

| Variable | Meaning |
|---|---|
| `WARDORI_URL`, `WARDORI_TOKEN` | Server and key for `--push` |
| `WARDORI_ALLOW_HTTP` | `1`: send the token over plain http to another machine. Avoid it. |
| `WARDORI_ENV` | Default for `--env` |
| `WARDORI_HOME` | Where `tools install` keeps the scanners (default `~/.local/share/wardori`) |
| `WARDORI_FORGE` | `github` or `gitlab` for self-hosted hosts when neither `GITHUB_SERVER_URL` nor `CI_SERVER_URL` matches |
| `GITHUB_TOKEN`, `GH_TOKEN`, `GITLAB_TOKEN` | For `fix --pr` and `comment` |

Scanners get only a short list of variables: proxies, certificates, cache directories, database mirrors
(`TRIVY_DB_REPOSITORY`, `GRYPE_DB_UPDATE_URL`, ...) and registry logins. Variables that filter results, such as
`TRIVY_SEVERITY`, are not passed on.

## Policy: `.wardori.yml`

`wardori init` writes a commented starter file.

| Key | Meaning |
|---|---|
| `fail_on` | `critical`, `high` (default), `medium`, `low`, `unknown`, or `none` (CISA KEV findings fail regardless of threshold unless ignored or `fail_on: none`) |
| `fail_on_fixable_only` | Dependencies without a fix do not fail the build |
| `fail_on_reachable_only` | Skip SCA failures only when proven `not_called` or `not_imported` (`unknown` reachability fails closed; non-SCA findings like secrets, SAST, and IaC still fail per `fail_on`). The skipped findings stay in the report, and `scan` prints how many there are and why |
| `fail_on_tests` | Code and infrastructure findings in test code also fail the build (default `false`, see below) |
| `verify_cmd` | Shell command run by `wardori fix --apply --verify` (or override with `--verify-cmd`) to verify tests/builds, see below |
| `ignore` | Rules with `id`, `path` or `package`, a required `reason`, and an optional `expires` date (expired rules stop applying automatically) |
| `exclude` | Globs that are not scanned at all. Every report states how many files were excluded. |
| `licenses` | `deny` and `allow` lists of SPDX IDs |
| `scanners` | Optional scanners to run: `checkov`, `grype`, `gitleaks-history` (secrets in earlier commits) |

Test code is a directory named `test`, `tests`, `__tests__`, `testdata`, `__mocks__`, `fixtures` or `e2e`, or a file named
like a Go, Python, Ruby or JavaScript test. Code and infrastructure findings there are reported with half the score and
do not fail the build, and neither does a finding in shipped code when
the only path from user input that Wardori finds goes through a test. Secrets and
dependencies in test code still fail it. Set `fail_on_tests: true` if you do not trust who names the files, for
example a coding agent that works without review.

`--policy-ref <commit>` reads the file from another commit. The CI templates use it so a pull request cannot relax
its own check.

`verify_cmd` runs in the root of a temporary copy of the project, for at most 5 minutes (`--verify-timeout 20m` changes that), after the upgraded
dependencies were installed there:

- npm, pnpm and yarn projects are installed as locked. Install scripts of the packages run.
- Python gets a new virtual environment that is active for `verify_cmd`, with what the upgraded lockfile or
  requirements files name. If the tests need more, install it first: `pip install -r requirements-dev.txt && pytest`.
  Upgrades in several Poetry or uv projects have to be verified one project at a time.
- Go needs no installation.

Most environment variables, including tokens, are not passed on, so a private registry has to be configured in your
user settings. Manifests and lockfiles are written to the project only if the command exits with 0 and no file of the
project changed in the meantime; files that git ignores do not count. Install the
dependencies there afterwards, for example with `npm ci`. The copy protects your files, not your machine: the
command and the upgraded packages run as you.

### `admit`

Settings of [`wardori admit`](ai-agents.md#check-packages-before-installing-them). Entries are `ecosystem:name` with
`npm`, `pypi`, `go` or `cargo`; only a policy can override a `BLOCK`, and `deny` wins over `allow`.

```yaml
version: 1
admit:
  allow: ["pypi:our-internal-package"]
  deny: ["npm:left-pad"]
  min_age_days: 30
  min_weekly_downloads: 100
  strict: false # true blocks what would be warned about
```

The command reads the working tree, or a commit with `--policy-ref`. The MCP tool reads only the committed file
(`HEAD`), so an agent cannot allow a package by editing it.
