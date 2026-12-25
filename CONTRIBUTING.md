# Contributing

Thank you for helping. For anything larger than a small fix, please open an issue first.

## Set up

You need Go 1.27, Node 22 and Docker.

```bash
make all
bin/wardori tools install
make test
```

Tests that lack something are **skipped**, not failed. For the full suite, start a throwaway database:

```bash
docker run -d --rm --name wardori-test -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17-alpine
export WARDORI_TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable'
make test
docker stop wardori-test
```

| Variable | Turns on |
|---|---|
| `WARDORI_TEST_DATABASE_URL` | Server tests. The tests create and drop data: never point it at a real server. |
| `WARDORI_LIVE=1` | Tests that download vulnerability databases |
| `WARDORI_NETWORK_TESTS=1` | Tests that call package registries |

To work on the dashboard with invented data, run `npm run mock` and `npm run dev` in `web/`.

## Rules

- A scanner that fails, or a file that could not be checked, must be visible in every report format. Never let a gap
  look like a clean result.
- A secret value never reaches a finding, a log or a permanent file.
- Everything in a scanned repository is hostile input.
- **Never copy rules** from `semgrep/semgrep-rules`, `opengrep/opengrep-rules` or a commercial product. Their
  licences forbid our use. Rules in `internal/rules` are original work, and each needs samples in `testdata`.
- Changes in behaviour come with a test. See [docs/architecture.md](docs/architecture.md) for the structure and the
  short list of allowed Go modules.
- After changing a dependency or a scanner version, run `scripts/notices.sh`.

## Pull requests

Keep them small, with one purpose, and use [Conventional Commits](https://www.conventionalcommits.org) for titles,
for example `fix(scanner): report unreadable files`. CI must pass.

## Releases

Tagging `vX.Y.Z` builds the release archives and the container image. A few steps after the tag are manual;
they are listed in the [release checklist](docs/release-checklist.md).
