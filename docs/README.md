# Documentation

Wardori is AI-native, fail-closed application security you run locally or self-host. It deduplicates open source
scanners, ranks findings by real-world risk, loops directly into AI coding agents over local stdio MCP, and
verifies auto-fixes with automatic rollback.

## Start here

| You want to | Read |
|---|---|
| Scan a project on your machine or launch `--local` | [Install the command line](install.md) |
| Connect Claude Code, Cursor, Codex, or Gemini CLI (7 MCP tools, `--format agent`, hooks) | [AI coding agents](ai-agents.md) |
| Gate every pull request fail-closed | [Run in CI](ci.md) |
| Configure `.wardori.yml` (`fail_on_reachable_only`, `verify_cmd`, expiring ignores) | [Configuration](configuration.md) |
| See what is checked per language, and what is only a suggestion | [Coverage](coverage.md) |
| Host the minimal governance dashboard for your team | [Self-hosting](self-hosting.md) |
| Sign in with Google, Entra ID, Okta or Keycloak, and limit who sees what | [Sign-in and access](sign-in.md) |
| Know what is checked and what is missed | [Coverage and limits](coverage.md) |
| See what is planned and what Wardori refuses to build | [Roadmap and Anti-Roadmap](roadmap.md) |
| Compare with Snyk, Aikido or DefectDojo | [vs Snyk](vs-snyk.md), [vs Aikido](vs-aikido.md), [vs DefectDojo](vs-defectdojo.md) |

Try it now:

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
wardori scan .
```

## What runs where

- **The command line & local MCP** scan directories or container images, output `--format agent` / JSON / SARIF / HTML, run `wardori verify`, apply self-verifying auto-fixes, and serve `wardori serve --local` in memory with no database.
- **The server** keeps findings over time, rescans repositories daily, and provides OIDC RBAC, audit logs, and MTTR / 30-day open-issue trends on Docker Compose and PostgreSQL.
- **The scanners** are separate programs with their own licences: Trivy, OSV-Scanner, Opengrep, Gitleaks and Syft, and optionally Grype, Checkov and `govulncheck`. `wardori tools install` downloads pinned versions and verifies their SHA-256 checksums.

What leaves your machine during a scan is listed in the
[README](../README.md#data-that-leaves-your-machine).

## For contributors

[Architecture and API](architecture.md), [access rules in detail](access.md) and
[contributing](../CONTRIBUTING.md) live in the repository.

Hướng dẫn tiếng Việt: [Cài đặt Wardori](install.vi.md).
