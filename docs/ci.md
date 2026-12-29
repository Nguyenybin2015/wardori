# Run in CI

Wardori is designed to be **fail-closed** in CI: if a scanner crashes, times out, or cannot check a manifest under `--strict`, the job exits with `2` instead of silently passing as green.

## GitHub Actions

Replace `COMMIT_SHA` below with the full commit hash of a [release](https://github.com/Nguyenybin2015/wardori/releases),
not `main`: the action receives your token. In the repository to scan, create
`.github/workflows/wardori.yml`:

```yaml
name: wardori
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Nguyenybin2015/wardori@COMMIT_SHA
        with:
          comment: "true"
          url: ${{ vars.WARDORI_URL }}
          token: ${{ secrets.WARDORI_TOKEN }}
```

On a pull request `.wardori.yml` is read from the base branch (`--policy-ref`), so a change cannot relax its own check. Leave out `url` and `token` if you have no dashboard. On forked or Dependabot pull requests where `secrets.WARDORI_TOKEN` is unavailable, the action runs the scan normally and skips `--push`. Otherwise the CI machine must reach the server over HTTPS.

The action also writes a SARIF file; its path is the output `sarif`, which is set only when the file is produced.

## Policy gating options (`.wardori.yml`)

Since `v0.4.0`, `.wardori.yml` supports tighter noise-control and verification rules directly in version control:

```yaml
version: 1
fail_on: high
fail_on_fixable_only: false
fail_on_reachable_only: true
verify_cmd: "go test ./..."
```

- `fail_on_reachable_only: true` — skip SCA failures only when a dependency finding is proven `not_called` or `not_imported`. Findings with `unknown` reachability fail closed, and non-SCA findings (secrets, SAST, IaC) still fail per `fail_on`. CISA KEV findings fail regardless of severity threshold unless ignored or `fail_on: none`. Note: call-graph reachability is Go-only (`--deep` via `govulncheck`); JS/TS and Python use import-level reachability.
- `verify_cmd` — command executed by `wardori fix . --apply --verify` (or override with `--verify-cmd`) to confirm tests/builds still pass after dependency upgrades. It runs in a temporary copy of the project with the upgraded dependencies installed; the manifests and lockfiles are changed only if it exits with 0.

See [Configuration](configuration.md#policy-wardoriyml) for the full policy reference.

## GitLab

Copy [`deploy/gitlab-ci.yml`](../deploy/gitlab-ci.yml) into your project, include it, and set the CI variable
`WARDORI_IMAGE` to a pinned release image, for example `ghcr.io/nguyenybin2015/wardori:v0.5.0`. Pin a version
instead of `latest`, so a new release cannot change your pipeline by itself. Merge requests use the policy of
the default branch.

## Any other system

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
~/.local/bin/wardori scan . --strict -o sarif=wardori.sarif
```

| Exit code | Meaning |
|---|---|
| `0` | Every scanner finished and nothing breaks the policy |
| `1` | There are findings the policy does not accept |
| `2` | A scanner failed; with `--strict` also when something could not be checked |

Automation rules set in the dashboard do not apply to `wardori scan` or its exit code. Use `.wardori.yml` for rules that should gate CI.

To fail only on new findings, keep a report of the main branch (`-o json=base.json`) and pass it with
`--baseline base.json`. For changes from people you do not trust, add `--untrusted --policy-ref <base commit>`:
the change can then neither relax its own policy nor make the scan contact hosts it names.

## Pull requests with fixes

The action can keep one pull request open with the dependency upgrades that `wardori fix` finds. It runs in your own CI, so
the Wardori server never needs a token that can write to your repositories. Use a workflow of its own, because the token
needs more rights than a scan of pull requests should have:

```yaml
name: wardori-fix
on:
  push: {branches: [main]}
  schedule: [{cron: "23 4 * * *"}]
permissions:
  contents: write
  pull-requests: write
jobs:
  fix:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Nguyenybin2015/wardori@COMMIT_SHA
        with:
          fail-on: none
          fix-pull-request: "true"
```

Replace `main` if your default branch has another name; on other branches nothing is opened. In the repository, turn on
Settings, Actions, General, "Allow GitHub Actions to create and approve pull requests".

- There is one pull request per base branch and scanned directory. When the upgrades change, or somebody changes the same
  files on the base branch, Wardori replaces its own commit and edits the title and the text.
- If anybody else commits to the branch, Wardori leaves it alone until the pull request is merged.
- If you close the pull request, Wardori opens a new one only when the upgrades are different. Deleting its branch counts as
  closing. `wardori fix . --pr` opens one in any case, on a branch of its own.
- New major versions are left out. Upgrades that failed are listed in the pull request, and tried again when
  the upgrades or the files change.
- When nothing is left to upgrade, an open pull request stays open. Close it yourself.
- GitHub does not start other workflows for a pull request that `GITHUB_TOKEN` opened. To run your tests on it, pass a
  fine-grained token with write access to contents and pull requests as `github-token`.

In any other system run `wardori fix . --pr --update --base main` on the default branch. It needs `GITHUB_TOKEN`, or
`GITLAB_TOKEN` with the scopes `api` and `write_repository`, and the package managers of your project, such as npm or Go: the
Wardori image does not contain them. Upgrades whose package manager is missing are left out.

## Secrets in earlier commits

`wardori scan . --with gitleaks-history`, or `scanners: [gitleaks-history]` in `.wardori.yml`, also looks through every commit
of the checked out branch. A secret that is no longer in the code is reported with the oldest commit that has it. The CI job
needs the whole history: set `fetch-depth: 0` for `actions/checkout`, or `GIT_DEPTH: 0` in GitLab. With a shallow clone the
report says that commits are missing. Other branches, stashes and changes made only in a merge commit are not checked.

After you revoke the secret, ignore the issue: the text stays in the history, but it opens nothing any more.

## Check whether leaked keys still work

`wardori scan . --check-keys`, or `check-keys: "true"` in the action, asks the service that issued a key whether the
key still works. With `--with gitleaks-history` this includes the keys in earlier commits. **It sends each key to that
service**, over HTTPS and without the name of your project, and the request can appear in its log. It only reads, for
example the name of the user or the balance, and changes nothing there. It is off unless you ask for it, and
`.wardori.yml` cannot turn it on.

It knows keys of Anthropic, DigitalOcean, GitHub, GitLab, Hugging Face, Notion, npm, OpenAI, Postman, SendGrid, Slack,
Stripe and Telegram. AWS keys and passwords are not checked. Keys that `.wardori.yml` ignores are sent as well. A key
that works gets 300 points more. "Refused" does not mean harmless: only the public services are asked, so a key for
your own GitHub Enterprise or GitLab server is refused too.

## Send results to the dashboard

Create a key for one project on its page in the dashboard, store it as a secret, and add `--push`:

```bash
export WARDORI_URL=https://wardori.example.com
export WARDORI_TOKEN=wdr_paste_your_key
wardori scan . --project "acme/shop" --env production --push
```
