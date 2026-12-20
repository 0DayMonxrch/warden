# Changelog

## Unreleased

### Changed

- Errors, such as an unreadable file or an unknown flag, now exit with code 2. Exit code 1 means only that the CI gate found something. Pipelines that check for exactly 1 on errors must be updated.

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
