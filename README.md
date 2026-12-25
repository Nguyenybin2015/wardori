<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" alt="Wardori" width="320">
</picture>

Self-hosted application security. Wardori runs proven open source scanners,
merges their results into one list without duplicates, ranks it by real-world
risk, and tracks it in a dashboard.

[Website and demo](https://nguyenybin2015.github.io/wardori/) | [Documentation](https://nguyenybin2015.github.io/wardori/docs/) | [Self-hosting](https://nguyenybin2015.github.io/wardori/docs/self-hosting/)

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
    wardori container alpine:latest
    wardori sbom . -o sbom.json
    wardori fix .               # show the plan; --apply edits, --pr opens a pull request
    wardori init                # starter .wardori.yml policy

`scan` exits with 0 when clean, 1 when the policy is violated, and 2 when a
scanner failed, so a failure never passes for a clean result. What could not be
checked, such as a `package.json` without a lockfile, is a `WARNING` in every
report; `--strict` makes it exit with 2.

Other useful flags: `-o sarif=out.sarif`, `--baseline old.json` (fail only on new
findings), `--only sca,code,iac,secret`, `--deep` (Go call graph, needs
govulncheck), `--with checkov`, `--offline` (after `wardori tools update-db .`).

## Server

    git clone https://github.com/Nguyenybin2015/wardori && cd wardori
    cp .env.example .env          # set POSTGRES_PASSWORD
    docker compose up -d          # pulls the prebuilt ghcr.io image, no build
    docker compose exec -T wardori wardori user create you@example.com --org default <<< 'a long password'

The image is `ghcr.io/nguyenybin2015/wardori`; pin a release by setting `WARDORI_VERSION=v0.2.0` in `.env`
instead of floating on `latest`. Open http://localhost:8686, create an API token under Settings, then:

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
- [Configuration](docs/configuration.md)
- [Access rules in detail](docs/access.md)
- [Architecture and API](docs/architecture.md)
- [Contributing](CONTRIBUTING.md), [security policy](SECURITY.md), [changelog](CHANGELOG.md)
- [Third-party software](THIRD_PARTY.md); `wardori licenses` prints all licence texts
