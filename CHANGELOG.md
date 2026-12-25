# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com). Versions follow [Semantic Versioning](https://semver.org).

## Unreleased

- Prebuilt multi-arch server image at `ghcr.io/nguyenybin2015/wardori` (linux/amd64 and linux/arm64), signed
  with Cosign and covered by a build provenance attestation; release archives are attested too
- `docker compose up -d` now pulls the prebuilt image instead of building it; pin a release with
  `WARDORI_VERSION` in `.env`, or build from source with `docker-compose.override.yml.example`

## 0.1.0 - 2026-12-25

First public version.

- Scans of dependencies, code, containers, infrastructure, secrets and licences, merged into one ranked list
- SBOM, upgrade plans, pull requests and pull request comments
- Dashboard with single sign-on, access by project and environment, and scan keys for one project
- GitHub Action and GitLab template
