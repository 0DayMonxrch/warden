# Changelog

## v0.2.0 - 2026-12-21

### Added

- Web app at https://warden.dibyadipan.me: sample reports without an account, and Google sign-in to scan your own Dockerfile, Compose file or Kubernetes manifest. Files are scanned in memory and never stored; reports are not kept.
- `POST /v1/scans` and `GET /v1/me` JSON API for signed-in users, with one error schema.
- Deploys to AWS Lambda behind a Cloudflare Worker from GitHub Actions with OIDC, and rolls back if the health check fails.
- Dockerfiles that use `ENV --unset` or `LABEL --unset` are scanned instead of rejected (BuildKit 0.35.2).

### Changed

- A file read as a Dockerfile must be one: every instruction must be known, and FROM must come first (only ARG may precede it). Plain text forced to `--type dockerfile` now exits 2 instead of reporting findings.
- Errors, such as an unreadable file or an unknown flag, now exit with code 2. Exit code 1 means only that the CI gate found something. Pipelines that check for exactly 1 on errors must be updated.

### Fixed

- RULE-002 now reports an image that runs as root because `FROM --reset=user` or `--reset=all` drops the user inherited from an earlier stage.

## v0.1.0 - 2026-12-20

First tagged release.

### Added

- Dockerfile scan with trivy-checks rules and RULE-002. `warden rules update` installs newer rules.
- Docker Compose scan with RULE-001 to RULE-007.
- Text and JSON reports, and a CI gate (`--ci`) with a severity threshold.
- Kubernetes manifests: 13 trivy-checks rules, with values read as kubectl reads them.
- Folder scan for Kubernetes manifests. The report lists every file that was not checked.
- RULE-008: finds workloads whose ServiceAccount can take over the cluster or namespace, across files.
- Report fields `related`, `filesSkipped` and `unresolved`. They are left out when empty.
