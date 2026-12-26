<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" alt="Wardori" width="270">
</picture>

[![Release](https://img.shields.io/github/v/release/Nguyenybin2015/wardori)](https://github.com/Nguyenybin2015/wardori/releases)
[![CI](https://github.com/Nguyenybin2015/wardori/actions/workflows/ci.yml/badge.svg)](https://github.com/Nguyenybin2015/wardori/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/github/license/Nguyenybin2015/wardori)](LICENSE)

**Every scanner you would run. One list you will read.**

Self-hosted application security. Wardori runs proven open source scanners,
merges their results into one list without duplicates, ranks it by real-world
risk, and tracks it in a dashboard. No account, no API key: the command line
works on its own, and the dashboard runs on your server.

[Website and demo](https://nguyenybin2015.github.io/wardori/) | [Documentation](https://nguyenybin2015.github.io/wardori/docs/) | [Self-hosting](https://nguyenybin2015.github.io/wardori/docs/self-hosting/)

</div>

![Overview](docs/screenshots/overview.png)

## What it does

| Area | Engine |
|---|---|
| Vulnerable dependencies | Trivy + OSV-Scanner, merged by alias |
| Code (SAST): JS/TS, Python, Go, Java, PHP, Ruby, C# | Opengrep with 140 original rules |
| Container images | Trivy, optional Grype |
| Terraform, Kubernetes, Dockerfile, ... | Trivy, optional Checkov |
| Secrets | Gitleaks, values always redacted |
| Licences | Trivy inventory + your allow/deny policy |
| SBOM (CycloneDX, SPDX) | Syft |
| Priority | CVSS, EPSS, CISA KEV, fix availability, reachability |

## Command line

Linux and macOS:

    curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh

This installs a prebuilt `wardori` and the pinned scanners, all SHA-256 verified. To build it
yourself, run `make install` (needs Go 1.27 and Node 22). Then:

    wardori scan .
    wardori scan . -o html=report.html   # report for the browser, no server needed
    wardori serve --local                # interactive local dashboard in RAM, no database needed
    wardori scan . --only secret         # leaked passwords and keys only, fast
    wardori container alpine:latest
    wardori sbom . -o sbom.json
    wardori fix .               # show the plan; --apply edits, --pr opens a pull request
    wardori init                # starter .wardori.yml policy

`scan` exits with 0 when clean, 1 when the policy is violated, and 2 when a
scanner failed, so a failure never passes for a clean result. What could not be
checked, such as a `package.json` without a lockfile, is a `WARNING` in every
report; `--strict` makes it exit with 2.

Other useful flags: `-o sarif=out.sarif`, `--baseline old.json` (fail only on new
findings), `--only sca,code,iac,secret,license`, `--deep` (Go call graph, needs
govulncheck), `--with checkov`, `--offline` (after `wardori tools update-db .`).

## How it compares

Checked against each vendor's own pages on 2026-12-26; details, sources and
Wardori's own limits are on the comparison pages.

| | Wardori | [Snyk](docs/vs-snyk.md) | [DefectDojo](docs/vs-defectdojo.md) |
|---|---|---|---|
| What it is | Scanner + self-hosted dashboard, Apache-2.0 | Hosted commercial scanning platform | Vulnerability management for results from 500+ tools; it does not scan itself |
| Hosting | Your machine or server | Vendor cloud (Broker bridges private networks on Enterprise) | Self-hosted Community Edition; Pro cloud or on-premises |
| Account / API key | None for the CLI | Required | Accounts in your instance |
| Price | Free | Free with test limits; Team $25/developer/month (5–10 developers); Enterprise credits | Community free; Pro $100/month + $0.15 per finding |
| SSO & risk scoring | OIDC SSO, per-project RBAC, and open EPSS/KEV/reachability 0–1000 score included | SSO/RBAC and SBOM on Enterprise; proprietary Priority Score | Community uses local accounts only; SSO, MFA, and EPSS/KEV prioritization are Pro-only |

Also: [Wardori vs Aikido](docs/vs-aikido.md), a hosted code-to-cloud
platform. Wardori has no IDE plugin, no DAST or cloud posture scanning and
no private vulnerability research feed; if you need those, the comparison
pages say which tool to pick instead.

## Server

    git clone https://github.com/Nguyenybin2015/wardori && cd wardori
    cp .env.example .env          # set POSTGRES_PASSWORD
    docker compose up -d          # pulls the prebuilt ghcr.io image, no build
    docker compose exec -T wardori wardori user create you@example.com --org default <<< 'a long password'

The image is `ghcr.io/nguyenybin2015/wardori` (`linux/amd64` and `linux/arm64`, Cosign-signed with SLSA build
provenance). Pull a pinned release directly with `docker pull ghcr.io/nguyenybin2015/wardori:v0.2.0`, or set
`WARDORI_VERSION=v0.2.0` in `.env` instead of floating on `latest`. Open http://localhost:8686, create an API token under Settings, then:

    WARDORI_URL=http://localhost:8686 WARDORI_TOKEN=wdr_... wardori scan . --push

Projects with a repository URL are cloned and rescanned daily, so new CVEs in
unchanged code are found. Put a TLS proxy in front before exposing the server. The [self-hosting guide](docs/self-hosting.md) covers TLS, backups and
upgrades.

## Access control

Single sign-on with any OpenID Connect provider, groups synced from it, and roles
granted per project and environment. Scan keys can be limited to one project and
environment. See [Sign-in and access](docs/sign-in.md).

![Access](docs/screenshots/access.png)

## CI

- GitHub: use this repository as an action, see [Run in CI](docs/ci.md).
- GitLab: include `deploy/gitlab-ci.yml`.
- `wardori comment --report r.json --pr 12` keeps one comment up to date.
  Self-hosted forges may need `WARDORI_FORGE=github|gitlab`.
- pre-commit: this repository ships two hooks in `.pre-commit-hooks.yaml` —
  `wardori-secrets` on every commit and `wardori-scan` before push. Wardori
  must be installed first (`wardori tools install` included):

      # .pre-commit-config.yaml
      repos:
        - repo: https://github.com/Nguyenybin2015/wardori
          rev: main  # pin a release tag once the hooks are in one
          hooks:
            - id: wardori-secrets
            - id: wardori-scan

- AI coding agents: [`skills/wardori-security-scan/SKILL.md`](skills/wardori-security-scan/SKILL.md)
  teaches Claude Code, Cursor, Codex, Gemini CLI and similar agents to
  install Wardori, scan and read the ranked JSON report. See
  [Use Wardori from an AI coding agent](docs/ai-agents.md).

## Limits

- Automatic fixes: npm (`package-lock.json`), Go modules and pinned
  `requirements.txt`. Other ecosystems get a recommendation only.
- Reachability: call graph for Go only; import analysis for JS/TS and Python.
- Code analysis follows data across files for ES modules and Python imports, but
  not through CommonJS `require` with destructuring.
- Dependencies without a lockfile or exact version are not checked, only reported.
- Secrets are searched in the current files, not in the git history.
- Gitleaks skips a few well-known library file names, such as `bootstrap.js`.
- Findings whose severity is unknown fail a build only with `fail_on: unknown`.
- `fix` may raise the `go` version in `go.mod` when an upgrade needs it.
- Minified JavaScript is skipped by code analysis. A JavaScript file that is damaged from the first line on is
  skipped by Opengrep without a message.
- Transitive dependencies of a plain `requirements.txt` are not resolved.
- `# trivy:ignore` comments in infrastructure files still hide findings.
- SSO is OpenID Connect only: no SAML, no SCIM, no custom roles.
- No IDE plugin, Jira integration or native Windows support yet.
- The vulnerability data is public (Trivy DB, OSV); there is no private research feed.

## Data that leaves your machine

CVE ids go to api.first.org (EPSS). OSV-Scanner sends package names and versions
to osv.dev. Trivy downloads its databases from container registries. The list of
exploited vulnerabilities comes from cisa.gov, or a copy on GitHub. `--deep` may
download Go modules. `--offline` prevents all of this.

For a `pom.xml`, Trivy also asks the Maven repositories named in it. Use
`--untrusted` for code you do not trust; the server and the CI templates do so for
cloned repositories and pull requests.

`wardori tools install` downloads the scanners from GitHub.

## Licence

[Apache-2.0](LICENSE). The scanners keep their own licences, see [THIRD_PARTY.md](THIRD_PARTY.md).

## Documentation

- [Install the command line](docs/install.md) ([Tiếng Việt](docs/install.vi.md))
- [Self-hosting](docs/self-hosting.md)
- [Sign-in and access](docs/sign-in.md)
- [Run in CI](docs/ci.md)
- [Use Wardori from an AI coding agent](docs/ai-agents.md)
- Comparisons: [vs Snyk](docs/vs-snyk.md), [vs Aikido](docs/vs-aikido.md),
  [vs DefectDojo](docs/vs-defectdojo.md)
- [Configuration](docs/configuration.md)
- [Access rules in detail](docs/access.md)
- [Architecture and API](docs/architecture.md)
- [Contributing](CONTRIBUTING.md), [security policy](SECURITY.md), [changelog](CHANGELOG.md)
- [Third-party software](THIRD_PARTY.md); `wardori licenses` prints all licence texts
