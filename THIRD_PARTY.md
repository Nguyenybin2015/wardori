# Third-party software

Scanners are separate programs, downloaded unmodified from their projects.

| Tool | Licence | Source |
|---|---|---|
| Trivy | Apache-2.0 | https://github.com/aquasecurity/trivy |
| OSV-Scanner | Apache-2.0 | https://github.com/google/osv-scanner |
| Syft, Grype | Apache-2.0 | https://github.com/anchore |
| Opengrep | LGPL-2.1 | https://github.com/opengrep/opengrep |
| Gitleaks | MIT | https://github.com/gitleaks/gitleaks |
| Checkov (optional) | Apache-2.0 | https://github.com/bridgecrewio/checkov |
| govulncheck (optional) | BSD-3-Clause | https://github.com/golang/vuln |

Go modules, React and the font in the program are listed with their full licence
texts, and those of the scanners, in
[THIRD_PARTY_NOTICES.txt](internal/notices/THIRD_PARTY_NOTICES.txt). `wardori licenses`
prints the same text, so every copy of the program carries it.

The website in `site/` uses GSAP under its
[standard licence](https://gsap.com/standard-license); it is not part of the program.

The Docker image contains some of these programs, so whoever distributes it must
follow their licence terms, including the LGPL for Opengrep.

**Do not add rules from `semgrep/semgrep-rules` or `opengrep/opengrep-rules`.**
Their licences (Semgrep Rules License, Commons Clause) restrict commercial use.
Every rule in `internal/rules` is original work.
