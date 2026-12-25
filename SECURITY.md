# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use **Security > Report a vulnerability** in this repository on GitHub, which
reaches the maintainers privately.

Include the version (`wardori --version`), what an attacker can do, and the steps to reproduce it. Never include
real secrets or data that belongs to someone else.

We aim to answer within 7 days and to publish a fix, with credit if you want it, within 90 days.

## Supported versions

Only the latest release and the main branch get fixes.

## In scope

- The command line, the server, the dashboard, the GitHub Action and the GitLab template.
- Anything that makes a real problem disappear without a trace: a scan that wrongly looks clean is a vulnerability
  here, not an ordinary bug.
- A scanned repository that runs code, reads files outside itself or reaches the network of the server.

Vulnerabilities in Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft and Grype belong to those projects. Tell us as well
if we need to change a pinned version.
