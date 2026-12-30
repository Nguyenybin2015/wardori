# What is checked, per language

What Wardori does for each language, and which of it is proven by a test. "In CI" means that every change to Wardori runs the
real scanners and package managers on [small projects with known flaws](../cmd/wardori/testdata/corpus) and checks what they
find, what they leave alone and which upgrades are applied.

## Vulnerable dependencies

| Language | Files that are read | Is the package used? | Upgrade |
|---|---|---|---|
| JavaScript, TypeScript | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` | By import: `imported` or `not_imported`. In CI | Automatic for npm (in CI), pnpm and Yarn. Bun: suggestion only |
| Python | `requirements.txt` with exact versions, `poetry.lock`, `uv.lock`, `Pipfile.lock` | By import: `imported`, otherwise `unknown`. In CI | Automatic for pinned `requirements.txt` (in CI), Poetry and uv. Others: suggestion only |
| Go | `go.mod`, `go.sum` | By import. With `--deep` by call graph: `called` or `not_called`. In CI | Automatic. In CI |
| Java, Kotlin | `pom.xml`, `gradle.lockfile` | `unknown` | Suggestion only |
| PHP, Ruby, Rust, .NET, Elixir, Dart | `composer.lock`, `Gemfile.lock`, `Cargo.lock`, `packages.lock.json`, `mix.lock`, `pubspec.lock` | `unknown` | Suggestion only |

- `fail_on_reachable_only` skips a finding only for `not_imported` and `not_called`. For a language that always gives `unknown`,
  it changes nothing.
- Python never gives `not_imported`: a package can have another name than what is imported, or be used by a framework.
- Go gives `not_called` only if neither your module nor any module it requires contains cgo code, which the call graph cannot see.
  `golang.org/x/text` contains some, so its flaws stay `imported`.
- "Automatic" means that `wardori fix --apply` can do it. Whether your project still works is known only with `--verify` and a
  `verify_cmd` that tests it. An upgrade to a new major version is only a suggestion, unless you
  add `--allow-major`.

## Code

Wardori's own rules cover JavaScript and TypeScript, Python, Go, Java, PHP, Ruby and C#. Every rule has a test with code it must
report and similar code it must not. For other languages, code is not analysed.

## Secrets and infrastructure

Secrets are searched in the current files, and in earlier commits with `--with gitleaks-history`. Infrastructure checks are those of Trivy: Terraform, CloudFormation, Kubernetes, Helm and
Dockerfiles. They leave gaps. For example, SSH open to the internet is reported, but PostgreSQL open to the internet is not.

## Run the checks yourself

```bash
wardori tools install
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
WARDORI_CORPUS=1 go test ./cmd/wardori -run Corpus -v
```

They need the network, npm, Python 3 with `venv`, and Go.
