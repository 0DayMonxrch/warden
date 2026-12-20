# Changelog

## Unreleased

### Added

- Kubernetes manifests: 13 trivy-checks rules, with values read as kubectl reads them.
- Folder scan for Kubernetes manifests. The report lists every file that was not checked.
- RULE-008: finds workloads whose ServiceAccount can take over the cluster or namespace, across files.
- Report fields `related`, `filesSkipped` and `unresolved`. They are left out when empty.

### Changed

- Findings of equal severity are sorted by file before line.
