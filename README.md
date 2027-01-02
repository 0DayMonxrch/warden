# Warden 🛡️

[![CI](https://github.com/0DayMonxrch/warden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0DayMonxrch/warden/actions/workflows/ci.yml)

A static security scanner for **Dockerfiles**, **Docker Compose** files and **Kubernetes manifests**, written in Go. It finds misconfigurations that lead to container escape, privilege escalation and leaked secrets, and can fail a CI pipeline when it does.

> ### 📐 [Architecture and design decisions →](docs/ARCHITECTURE.md)
> How Warden works, its threat model, and the reasoning and tradeoffs behind each major decision.
>
> ### 🌐 [Live demo →](https://warden.dibyadipan.me)
> Open a sample report without an account, or sign in to scan your own file. Files are never stored.

## Highlights

- **Finds attack paths across files.** Follows workload → ServiceAccount → binding → role, and reports workloads that could take over the cluster.
- **Hard to bypass.** Real parsers, not regex. YAML aliases, merge keys and kubectl's value rules are applied before scanning, and input Warden cannot read is an error, never a clean result.
- **Maintained rules.** Runs 39 rules from [trivy-checks](https://github.com/aquasecurity/trivy-checks) in an embedded, sandboxed [Open Policy Agent](https://www.openpolicyagent.org/), plus 8 native Go rules for what Trivy does not cover.
- **Offline and fast.** The rules are built into the binary. A typical file takes about 35 ms.
- **Secured end to end.** The web app runs on AWS Lambda behind Cloudflare, stores nothing, and deploys through OIDC without stored keys. It had a [security review](docs/ARCHITECTURE.md#security-review-2026-12-21) before launch.

```text
Dockerfile   -> BuildKit parser -> trivy-checks rules (OPA) + native rule --\
Compose file -> YAML resolver   -> native rules ----------------------------+-> report + CI gate
K8s manifest -> YAML resolver   -> trivy-checks rules (OPA) + RBAC path ----/
```

## Example

These four manifests define one attack path. The Deployment passes when scanned alone; scanned as a folder, Warden shows every step:

```text
$ warden scan testdata/samples/k8s.rbac-path

[CRITICAL] RULE-008: Workload Can Take Over the Cluster Through RBAC
    Location     : 1-deployment.yml (Line 3)
    Finding      : Deployment "dashboard" runs as ServiceAccount "dashboard", which can read secrets in the whole cluster
    Path         : -> ServiceAccount "dashboard" (2-serviceaccount.yml:1)
                   -> ClusterRoleBinding "dashboard-reader" grants ClusterRole "reader" (3-binding.yml:1)
                   -> ClusterRole "reader" can read secrets (4-role.yml:8)
```

(Output shortened.)

## Quick start

Requires Go 1.27.1 or newer.

```bash
git clone https://github.com/0DayMonxrch/warden.git
cd warden
go build -o warden ./cmd/warden

./warden scan testdata/samples/Dockerfile.python-careless   # one file
./warden scan testdata/samples/k8s.rbac-path                # a folder of manifests
./warden scan --ci --severity-threshold HIGH <file>         # CI gate
./warden scan --format json <file>                          # JSON report
./warden rules update                                       # newer trivy-checks rules
```

Exit codes: `0` passed, `1` the CI gate found something, `2` the scan could not run. Reports are also saved to `results/`; use `--output-dir ""` to save nothing.

## Quality

Every pull request must pass tests with the race detector, `go vet`, `staticcheck` and `govulncheck`. Five fuzz targets run every week against hostile input.

Helm, Kustomize and Compose `extends` are not supported. See all [known limitations](docs/ARCHITECTURE.md#8-known-limitations).
