# Warden 🛡️

[![CI](https://github.com/0DayMonxrch/warden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0DayMonxrch/warden/actions/workflows/ci.yml)

A static security scanner for **Dockerfiles**, **Docker Compose** files and **Kubernetes manifests**, written in Go. It finds misconfigurations that lead to container escape, privilege escalation and leaked secrets, and can fail a CI pipeline when it does.

- **Scalable rules:** Dockerfiles are checked against 26 rules and Kubernetes manifests against 13 from [trivy-checks](https://github.com/aquasecurity/trivy-checks), run with [Open Policy Agent](https://www.openpolicyagent.org/). One command updates them, with no code change or rebuild.
- **Real parsers, not regex:** BuildKit's own parser for Dockerfiles and a YAML syntax tree for Compose and Kubernetes, so findings point to exact lines.
- **Hard to bypass:** YAML aliases, merge keys and multi-document files are resolved before scanning. Input Warden cannot read is an error, never a clean result.
- **Links files together:** a folder scan follows workload -> ServiceAccount -> binding -> role across manifests and reports workloads that could take over the cluster.
- **Offline by default:** a verified copy of the rules is built into the binary.
- **Fast:** about 34 ms for a Dockerfile or Kubernetes manifest and 4 ms for a Compose file.

## Try it online

**https://warden.dibyadipan.me**: open a sample report without an account, or sign in with Google to scan your own file (up to 2 MB). Files are scanned in memory and never stored. The web app runs the same parsers and rules as the CLI, on AWS Lambda behind Cloudflare.

## Quick start

Requires Go 1.27.1 or newer.

```bash
git clone https://github.com/0DayMonxrch/warden.git
cd warden
go build -o warden ./cmd/warden
./warden scan testdata/samples/Dockerfile.python-careless
```

Output, shortened:

```text
Summary: 5 findings [CRITICAL: 1, HIGH: 1, MEDIUM: 2, LOW: 1]

[1] [CRITICAL] DS-0031: Secrets passed via `build-args` or envs or copied secret files
    Finding      : Possible exposure of secret env "API_TOKEN" in ENV
[2] [HIGH    ] RULE-002: Container Running as Root
[3] [MEDIUM  ] DS-0001: ':latest' tag used
[4] [MEDIUM  ] DS-0004: Port 22 exposed
[5] [LOW     ] DS-0026: No HEALTHCHECK defined
```

## Usage

```bash
# Scan a Compose file
./warden scan testdata/samples/compose.web-stack.yml

# Scan a folder of Kubernetes manifests, including subfolders
./warden scan testdata/samples/k8s.rbac-path

# Print JSON
./warden scan --format json testdata/samples/compose.web-stack.yml

# CI gate: fail on any finding at or above the threshold (default HIGH)
./warden scan --ci --severity-threshold MEDIUM testdata/docker-compose.secure.yml

# Download the latest trivy-checks rules
./warden rules update

# Show how Warden parses a file
./warden parse testdata/samples/Dockerfile.go-service
```

| Exit code | Meaning |
|---|---|
| 0 | The command finished and, with `--ci`, the gate passed |
| 1 | `--ci` found something at or above the threshold |
| 2 | Error: the input could not be read, a flag was wrong or the report could not be saved |

v0.1.0 exits 1 for errors too.

Reports are also saved to `results/`. Change that with `--output-dir <dir>`, or pass `--output-dir ""` to save nothing.

## How it works

```text
Dockerfile   -> BuildKit parser -> trivy-checks rules (OPA) + RULE-002 --\
Compose file -> YAML resolver   -> native Go rules RULE-001 to RULE-007 --+-> report + CI gate
K8s manifest -> YAML resolver   -> trivy-checks rules (OPA) + RULE-008 --/
```

**Rule updates are safe.** `warden rules update` checks the download against its SHA-256 digest and compiles it before it replaces the current rules. If anything fails, the old rules stay in use. Imported rules cannot access the network or environment. Every Dockerfile and Kubernetes report names its ruleset, and `warden rules update --ref sha256:...` pins one version.

**Attack path across files.** The four files in [`testdata/samples/k8s.rbac-path`](testdata/samples/k8s.rbac-path) define one path. The Deployment passes when scanned alone; scanned as a folder, the report shows every step:

```text
[CRITICAL] RULE-008: Workload Can Take Over the Cluster Through RBAC
    Location     : 1-deployment.yml (Line 3)
    Finding      : Deployment "dashboard" runs as ServiceAccount "dashboard", which can read secrets in the whole cluster
    Path         : -> ServiceAccount "dashboard" (2-serviceaccount.yml:1)
                   -> ClusterRoleBinding "dashboard-reader" grants ClusterRole "reader" (3-binding.yml:1)
                   -> ClusterRole "reader" can read secrets (4-role.yml:8)
```

**Native rules cover Compose**, because Trivy publishes none for it, and the Kubernetes attack path. Each one maps to a real attack:

| Rule | Severity | Detects | Attack prevented |
|---|---|---|---|
| RULE-001 | CRITICAL | Docker socket mounted, directly or through a parent directory | Host takeover through the Docker API |
| RULE-002 | HIGH | Container running as root (also checks Dockerfiles) | Root on the host after a container escape |
| RULE-003 | MEDIUM | Default or dangerous Linux capabilities | Kernel and namespace abuse |
| RULE-004 | MEDIUM | Missing `no-new-privileges` | Escalation through setuid binaries |
| RULE-005 | HIGH | No CPU or memory limit | Denial of service on the host |
| RULE-006 | MEDIUM | Writable root filesystem | Tampering and malware persistence |
| RULE-007 | CRITICAL | Privileged mode | Host takeover through host devices |
| RULE-008 | CRITICAL | Kubernetes workload whose ServiceAccount can read secrets, create pods or change permissions | Cluster or namespace takeover with a stolen token |

## Testing

```bash
# All tests, with the race detector
go test -race ./...

# Check the engine against annotated sample files
go test ./cmd/warden -run TestSamples -v

# Fuzz the rule engine with hostile Dockerfiles
go test ./pkg/trivy -run '^$' -fuzz FuzzEvaluate -fuzztime 30s
```

Files in [`testdata/samples`](testdata/samples) mark their expected findings in comments. The test checks rule IDs and line numbers.

Every pull request must pass the tests with the race detector, `gofmt`, `go vet`, `staticcheck` and `govulncheck`. All five fuzz targets run for 10 minutes each week.

## Known limitations

- Variables such as `${VAR}` or `USER $APP_USER` are not resolved by the native rules. An unresolved `privileged` value is reported as privileged.
- Compose `extends`, `include` and override files are not followed.
- Folder scans cover Kubernetes manifests only. JSON files and symbolic links are skipped, and the report lists every skipped file. A file with broken YAML, such as a Helm template, fails the scan.
- Helm and Kustomize are not supported.
- The web app scans one file at a time and refuses files over 2 MB, over 10,000 lines, or Dockerfiles with over 1,000 instructions. Use the CLI for larger inputs and folders.
- Every capability added in a Kubernetes manifest is reported as MEDIUM, from `NET_BIND_SERVICE` to `ALL`. Only `SYS_ADMIN`, by that exact name, is HIGH and fails the default CI gate.
- RULE-008 sees only the scanned files. Bindings to roles defined elsewhere are listed in the report but do not fail the CI gate. Bindings to groups such as `system:serviceaccounts` are not followed, and a missing namespace counts as `default`.
