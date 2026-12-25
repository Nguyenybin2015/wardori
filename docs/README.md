# Documentation

Wardori runs open source scanners over your code, dependencies, containers and infrastructure, merges what they
find into one list, and ranks it by real-world risk. You can use the command line alone, or host the dashboard for
your team.

## Start here

| You want to | Read |
|---|---|
| Scan a project on your machine | [Install the command line](install.md) |
| Host the dashboard for your team | [Self-hosting](self-hosting.md) |
| Sign in with Google, Entra ID, Okta or Keycloak, and limit who sees what | [Sign-in and access](sign-in.md) |
| Check every pull request | [Run in CI](ci.md) |
| Let an AI coding agent run the scan | [AI coding agents](ai-agents.md) |
| Compare with Snyk, Aikido or DefectDojo | [vs Snyk](vs-snyk.md), [vs Aikido](vs-aikido.md), [vs DefectDojo](vs-defectdojo.md) |
| Look up a setting or write the policy | [Configuration](configuration.md) |

Try it now:

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
wardori scan .
```

## What runs where

- **The command line** scans a directory or an image and prints a report. It works alone and needs no server.
- **The server** keeps findings over time, rescans repositories every day and controls access. It runs on your
  machine with Docker Compose and PostgreSQL.
- **The scanners** are separate programs with their own licences: Trivy, OSV-Scanner, Opengrep, Gitleaks and Syft,
  and optionally Grype, Checkov and govulncheck. `wardori tools install` downloads pinned versions and checks them.

What leaves your machine during a scan is listed in the
[README](../README.md#data-that-leaves-your-machine).

## For contributors

[Architecture and API](architecture.md), [access rules in detail](access.md) and
[contributing](../CONTRIBUTING.md) live in the repository.

Hướng dẫn tiếng Việt: [Cài đặt Wardori](install.vi.md).
