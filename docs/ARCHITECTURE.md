# Warden architecture

Warden is a static security scanner for Dockerfiles, Docker Compose files and Kubernetes manifests. It ships as an offline CLI with a CI gate, and as a web app at https://warden.dibyadipan.me that runs the same scan code.

This document is the specification and the architecture decision record (ADR) for the project. Read sections 1 to 4 to work on the code, and section 7 before changing a design choice.

**Contents:** [1 Scope](#1-scope-and-principles) · [2 Overview](#2-system-overview) · [3 Scan pipeline](#3-scan-pipeline) · [4 Web app](#4-web-app) · [5 Security](#5-security) · [6 CI and deployment](#6-ci-and-deployment) · [7 Decisions](#7-architecture-decisions) · [8 Limitations](#8-known-limitations) · [9 Changing Warden](#9-changing-warden)

## 1. Scope and principles

| In scope | Out of scope |
|---|---|
| Dockerfile, Compose file, Kubernetes manifest; one file or stdin | Helm, Kustomize, live clusters, CRDs |
| A folder of Kubernetes manifests, with links followed across files | Folder scans for Dockerfiles and Compose |
| Text and JSON reports, CI gate by severity | SARIF, suppressions, automatic fixes |
| Web app: one file per scan, nothing stored | Report history, scanning from a URL |

Four principles explain most of the code:

1. **Fail closed.** Input Warden cannot read is an error, never a clean result. In a CI gate, a false "clean" is a bypass.
2. **See what the real tool sees.** Docker, Compose and kubectl decide what a file means. Where Warden's reading differs from theirs, an attacker can hide.
3. **Scanned content is hostile.** It can attack the parser, the terminal, the output directory or the browser.
4. **Offline and reproducible.** A scan makes no network calls, and the report names the exact ruleset it used.

## 2. System overview

```mermaid
flowchart LR
  CLI[cmd/warden<br/>CLI] --> SCAN
  WEB[cmd/warden-web<br/>internal/web] --> SCAN
  SCAN[pkg/scan<br/>detect, parse, run] --> PARSE
  subgraph PARSE[pkg/parser]
    D[dockerfile<br/>BuildKit]
    C[compose]
    K[kubernetes]
    Y[yamltree<br/>aliases, merges, limits]
    C --> Y
    K --> Y
  end
  SCAN --> RULES[pkg/rules<br/>engine + RULE-001..008]
  SCAN --> TRIVY[pkg/trivy<br/>OPA + trivy-checks]
  TRIVY -. implements Provider .-> RULES
  RULES --> REPORT[pkg/report<br/>text, JSON]
```

| Package | Responsibility |
|---|---|
| `cmd/warden` | Flags, input reading, folder walk, exit codes |
| `cmd/warden-web` | Server startup, configuration, graceful shutdown |
| `pkg/scan` | Type detection, parsing and rule execution. The only entry point, so the CLI and the web app report the same findings |
| `pkg/parser/*` | Text to typed models that keep line numbers |
| `pkg/rules` | `Rule` and `Provider` interfaces, registry, native rules, sorting |
| `pkg/trivy` | Compiles and runs the imported Rego rules; downloads, verifies and installs updates |
| `pkg/report` | Report model, text and JSON output, safe file writes, terminal escaping |
| `internal/web` | Handlers, sign-in, sessions, limits, templates, embedded assets |
| `rulesets/rules.json` | Published metadata of the native rules; a test keeps it equal to the Go code |

**Layout rule:** logic shared by both programs goes in `pkg/`. Application-only code goes in `internal/` ([ADR-011](#adr-011-shared-code-in-pkg-web-code-in-internal)).

## 3. Scan pipeline

```text
Dockerfile   -> BuildKit parser -> 26 trivy-checks rules (OPA) + RULE-002 --\
Compose file -> YAML resolver   -> RULE-001 to RULE-007 --------------------+-> sort -> report -> CI gate
K8s manifest -> YAML resolver   -> 13 trivy-checks rules (OPA) + RULE-008 --/
```

1. **Detect** (`scan.DetectType`). Kubernetes is recognised by content before any file name is considered. Otherwise a manifest named `docker-compose.yml` would be scanned as something kubectl does not see.
2. **Parse.** Each parser returns a model with line numbers, or an error.
3. **Evaluate** (`rules.Scan`). Registered native rules run first, then each `Provider`. Any failure fails the scan, because partial findings could pass the gate.
4. **Sort** by severity, file, line and rule ID, so the same input gives the same report.
5. **Report and gate.** `--ci` exits 1 if a finding is at or above `--severity-threshold` (default `HIGH`).

### Parsing

- **Dockerfile.** BuildKit's parser accepts any line as an instruction, so Warden also requires known instructions, and `FROM` first (only `ARG` may precede it).
- **YAML.** `yamltree.Resolver` expands aliases and `<<` merges, and rejects duplicate keys. Expanded nodes keep their original line. Limits: depth 100 and 200,000 nodes per file, which stops alias bombs and self-references.
- **Kubernetes values** are converted as kubectl does. Each row below would otherwise hide a finding:

| Input | What kubectl does | What Warden does |
|---|---|---|
| `privileged: yes`, `on`, `y` | Reads `true` (YAML 1.1) | Converts to `true` |
| Objects inside `items`, on any `kind` | Unpacks them | Unpacks them |
| `PodList` items without `kind` | Treats them as Pods | Takes the kind from the list |
| `!!binary` keys or values, custom tags | Decodes or ignores the tag | Rejects the file |
| `generateName` without `name` | Creates the object | Supplies a placeholder; rules report nothing without a name |
| `securityContext:` left empty | Not set | Drops nulls, which make the rule library skip the container |
| Duplicate keys | Last one wins | Rejects the file |
| A top-level `review` key | Rejects it, unless validation is off | Removes it; the rule library would inspect `review.object` instead |

### Imported rules

`pkg/trivy` runs rules from [aquasecurity/trivy-checks](https://github.com/aquasecurity/trivy-checks) with Open Policy Agent (OPA).

- **Input contract.** Rules query a document in Trivy's internal shape, built in `input.go` and `kubernetes.go`. A difference from that shape makes a rule miss *silently*, so every imported Kubernetes rule is covered by a fixture that makes it fire.
- **Line numbers.** Each YAML mapping carries its lines under `__defsec_metadata`. A rule passes the mapping to `result.new`, which copies the lines into the finding. Manifests that contain this key are rejected, because they could forge lines.
- **Built-ins.** Warden supplies two functions that Trivy normally provides: `result.new` and `sh.parse_commands`.
- **`DS-0002` is skipped.** It accepts a `USER` set in any stage. `RULE-002` follows the final stage.

### Native rules

| Rule | Severity | Target | Detects |
|---|---|---|---|
| RULE-001 | CRITICAL | Compose | Docker socket mounted, directly or through a parent directory |
| RULE-002 | HIGH | Dockerfile, Compose | Container runs as root, following stage inheritance and `FROM --reset` |
| RULE-003 | MEDIUM | Compose | Default capabilities kept, or dangerous ones added |
| RULE-004 | MEDIUM | Compose | `no-new-privileges` not set |
| RULE-005 | HIGH | Compose | No CPU or memory limit |
| RULE-006 | MEDIUM | Compose | Writable root filesystem |
| RULE-007 | CRITICAL | Compose | Privileged mode |
| RULE-008 | CRITICAL | Kubernetes | Workload that can take over the cluster or namespace through RBAC |

### RULE-008: the attack path across files

Each object can look harmless alone. The rule joins them:

```text
workload -> ServiceAccount -> RoleBinding / ClusterRoleBinding -> Role / ClusterRole
```

It fires when the role can read secrets, create pods (directly or through a controller), or use wildcards on all API groups or the RBAC group. The built-in `cluster-admin`, `admin` and `edit` roles count. The attack: compromise the application, read its mounted token, call the Kubernetes API.

- No ServiceAccount set means `default`. `automountServiceAccountToken: false` silences the rule; the pod's setting overrides the account's.
- Alternative spellings are followed: the deprecated `serviceAccount` field, a `User` subject named `system:serviceaccount:<ns>:<name>`, a projected token volume, and `resourceNames: [""]`, which is not a real restriction.
- If a folder holds several copies of a role or account, the dangerous copy counts.
- There is one finding per workload, so the report stays linear in the input size.

### Folder scans

| Case | Result |
|---|---|
| Valid YAML that is not a manifest, a JSON file, a symlink | Skipped and listed in the report |
| Broken YAML (including Helm templates), or a limit exceeded | The scan fails |
| No manifests at all | The scan fails |

Limits: 1,000 YAML files, 10 MB per file, 1,000,000 nodes per folder. `os.Root` refuses to open anything outside the folder, even if a file is swapped for a symlink during the scan.

### CLI contract

| Exit code | Meaning |
|---|---|
| 0 | The scan finished and the gate passed |
| 1 | `--ci` found something at or above the threshold |
| 2 | Any error. Unknown errors default to 2, so a new error path cannot pass as a finding |

The JSON report has `targetFile`, `targetType`, `scannedAt`, `ruleset`, `summary` and `findings`. `related` (per finding), `filesSkipped` and `unresolved` appear only when they are not empty.

## 4. Web app

```mermaid
flowchart LR
  B[Browser] -->|HTTPS| CF[Cloudflare<br/>TLS, rate limit, Worker]
  CF -->|adds origin secret| L[AWS Lambda<br/>Web Adapter + Go server]
  L --> S[Scanner, in process<br/>embedded rules, no network]
  L -->|OIDC sign-in| G[Google]
  L -->|at startup| P[Parameter Store]
```

One Go binary serves HTML pages and a JSON API. Lambda Web Adapter turns Lambda events into plain HTTP, so the server runs the same way locally. Nothing is stored: a report exists only in the HTTP response.

| Method and path | Access | Result |
|---|---|---|
| `GET /`, `GET /demo`, `GET /demo/{sample}` | Public | First page and sample reports, computed once at startup |
| `GET /healthz` | Public | Liveness, used by the deploy smoke test |
| `GET /auth/google/login`, `GET /auth/google/callback` | Public | Sign-in |
| `POST /auth/logout` | Public | Clears the session cookie |
| `GET /scan`, `POST /scan` | Session | Upload or paste form, and its report |
| `POST /v1/scans` | Session | The CLI's JSON report |
| `GET /v1/me` | Session | The signed-in user |

"Public" still means through Cloudflare: every route requires the origin secret. API errors use one schema, `{"error": {"code": "...", "message": "..."}}`. Pages show styled HTML errors.

**Order of a scan request:** concurrency slot (503), rate limit (429), body (413), parse (422), scan. The cheapest refusals come first, so a refused request does not cost a 2 MB read.

| ID | Limit | Value |
|---|---|---|
| L1 | File size; scan time | 2 MB; 20 s |
| L2 | Scans per user | 10 per 10 minutes, per instance |
| L3 | Scans at once | 10 per process; Lambda reserved concurrency is the outer bound |
| | Lines per file | 10,000 (finding F1) |
| | Instructions per Dockerfile | 1,000 (finding F2) |
| | Edge rate limit on `/scan` and `/v1/scans` | 5 requests per 10 s per IP, at Cloudflare |

## 5. Security

### Trust boundaries

| Boundary | Main threats | Controls |
|---|---|---|
| Scanned file to parsers and OPA | Alias bombs, deep nesting, disguised values, rule bypass | Size, depth and node limits; kubectl-equivalent values; fuzzing; timeouts |
| Scanned text to terminal | Escape sequences, forged report lines | `EscapeTerminal`; newlines escaped in fields |
| Scanned repository to output directory | A symlink planted at `results/scan-output.json` | Write a temporary file and rename it; mode 0600 |
| Scanned text to HTML | XSS, bidirectional text tricks | `html/template`, strict CSP, bidi controls shown as markers |
| Rule registry to scanner | Malicious or broken rules | Digest check, compile before install, no non-deterministic built-ins |
| Internet to Lambda | Calls that bypass Cloudflare | Secret origin header, compared in constant time, on every route |
| Browser to server | CSRF, session forgery | `http.CrossOriginProtection`, `SameSite=Lax`, AES-GCM cookies |
| Google to server | Login CSRF, code or token replay | `state`, PKCE, `nonce`, ID token verification, fixed redirect URI |
| GitHub Actions to AWS | Stolen deploy credentials | OIDC, no stored keys, one-function role |

### Web requirements

Code comments and tests refer to these IDs.

| ID | Requirement |
|---|---|
| WS1 | A file is accepted only if a parser accepts it. It is never stored or logged |
| WS2 | The user comes only from the session, never from the request |
| WS4 | HTML is rendered with `html/template`; CSP without inline code; `nosniff`; `frame-ancestors 'none'` |
| WS5 | State-changing routes reject cross-site requests |
| WS6 | Sign-in uses `state`, `nonce` and PKCE, and verifies the ID token's signature, issuer, audience and expiry |
| WS7 | The session cookie is encrypted and authenticated, `HttpOnly`, `Secure`, `SameSite=Lax`, and lasts 6 hours |
| WS8 | Requests without the origin secret are rejected |
| WS9 | Secrets come from Parameter Store at startup, and are never in code, GitHub or logs |
| WS10 | Logs hold the user ID hash, size, type, duration and counts; never content, cookies or tokens |
| WS11 | The server fetches no URL given by a user |
| WS12 | Request bodies are bounded, and scans run under a timeout |
| WS13 | 429 over the user's rate; 503 with `Retry-After` at the concurrency cap |
| WS14 | Deploys use OIDC, with a role that can only update and publish one function |
| WS15 | The web app uses the embedded rules only |

| ID | Acceptance criterion |
|---|---|
| W1 | A visitor opens a sample report in one click, without signing in |
| W2 | The web app reports the same findings as the CLI |
| W3 | Over 2 MB gives 413, unparseable gives 422, and uploads never reach the disk |
| W5 | `<script>` in a scanned file is shown as text |
| W6 | Over the rate limit gives 429; at the concurrency cap, 503 |
| W8 | No file content, cookie or token appears in logs |
| W9 | Requests that did not come through Cloudflare are rejected |
| W10 | Every page links to the repository |
| W11 | A session expires after 6 hours |
| W12 | A merge to main deploys without stored keys, and rolls back if the smoke test fails |

WS3, W4 and W7 covered stored reports and were removed with them ([ADR-014](#adr-014-store-nothing)).

### Security review, 2026-12-21

Before launch, the web app was reviewed with `go vet`, staticcheck, gosec, govulncheck, a secrets scan, race tests, fuzzing and worst-case 2 MB inputs. It found four issues, all fixed with regression tests. gosec's four reports were false positives.

| ID | Finding | Cause | Fix |
|---|---|---|---|
| F1 (High, CVSS 6.5) | 2 MB of blank lines used 746 MB of heap and produced a 160 MB page. Instances have 512 MB | The limit bounded bytes, but cost grows per *line* | Refuse more than 10,000 lines. The API no longer builds display lines |
| F2 (Medium, 4.3) | 2,000 `RUN` instructions took 6 s, and 5,000 over 20 s | An imported rule compares `RUN` instructions pairwise | The web app refuses more than 1,000 instructions |
| F3 (Low, 3.1) | A panic in the scan goroutine would end the process | `net/http` recovers only in the handler's own goroutine | `recover` in the goroutine; answer 500; release the slot |
| F4 (Low) | Cutting a long file name could split a UTF-8 character | Cut at a byte offset | Cut at a character boundary |

**Accepted risks**

- A session cannot be revoked before it expires (at most 6 hours). Rotating the session key signs everyone out.
- The per-user rate limit is per Lambda instance. Lambda runs one request per instance, so in production the edge rate limit and reserved concurrency are the real bounds.
- F2 remains in the CLI. A CI runner has its own timeout.
- With a tag, `warden rules update` trusts TLS and the upstream registry account. Bundle signatures are not verified.

## 6. CI and deployment

**Pull requests** must pass `test` (`gofmt`, `go vet`, `go test -race`), `lint` (staticcheck) and `vuln` (govulncheck). A ruleset on `main` has no bypass, including for the owner. Five fuzz targets run for 10 minutes each week.

**Deployment** (`.github/workflows/deploy.yml`) runs after CI succeeds for a push to `main`:

1. Check out the exact commit CI tested, and build for `linux/arm64`.
2. Get short-lived AWS credentials through GitHub OIDC.
3. Update the function, publish a version, and move the `live` alias to it.
4. Request `/healthz` through Cloudflare. On failure, move the alias back.

`/healthz` answers only after the server has compiled the rules, loaded the templates and scanned the samples, so it checks more than liveness.

**Infrastructure** is created by hand:

| Part | Configuration |
|---|---|
| Lambda | `provided.al2023`, arm64, 512 MB, 25 s timeout, reserved concurrency 10, Lambda Web Adapter layer |
| Function URL | On the `live` alias, auth type `NONE`, protected by the origin secret |
| Execution role | Read `/warden/*` parameters, decrypt through Parameter Store, write its own logs |
| Deploy role | Trusted only for this repository's `production` environment; updates this function and its alias |
| Parameters (`SecureString`) | `/warden/origin-secret`, `session-key`, `user-id-key`, `google-client-secret` |
| Environment | `WARDEN_PUBLIC_URL`, `WARDEN_GOOGLE_CLIENT_ID`, `AWS_LWA_PORT=8080`, `AWS_LWA_READINESS_CHECK_PATH=/healthz` |
| Cloudflare | Worker `deploy/cloudflare/worker.js` with `ORIGIN_URL` and `ORIGIN_SECRET`; rate limiting rule |

The adapter's readiness check gets 403, because it has no origin secret. The adapter counts that as ready.

## 7. Architecture decisions

All decisions below are in force. To change one, edit its entry in the same pull request as the code.

### ADR-001: Real parsers, not regular expressions

- **Context.** The same setting can be written in many ways: aliases, flow style, quoting, line continuations. A regex sees text; the container runtime sees the value.
- **Decision.** BuildKit's parser for Dockerfiles; the `yaml.v3` syntax tree for Compose and Kubernetes.
- **Rejected.** Regex. `k8s.io/api` types, which lose line numbers and are a large dependency. BuildKit's stricter `instructions.Parse`, which refuses the labs-only `FROM --reset` flag that RULE-002 must read.
- **Tradeoffs.** BuildKit is a large dependency. Warden has to reproduce kubectl's value handling itself.
- **Watch for.** New Dockerfile syntax can open a gap. `FROM --reset=user` once hid a root container from RULE-002. Review syntax changes in BuildKit updates, not only green checks.

### ADR-002: Unreadable input is an error

- **Context.** In a gate, an empty result and a clean result look the same.
- **Decision.** Broken YAML, duplicate keys, unknown tags and exceeded limits fail the scan. Valid YAML that is not a manifest is skipped, but listed.
- **Rejected.** Skipping everything unreadable: a syntax trick would pass the gate.
- **Tradeoffs.** A folder that contains Helm templates fails until they are rendered.

### ADR-003: Run trivy-checks in embedded OPA

- **Context.** Hand-written rules do not scale, and maintained ones exist.
- **Decision.** Embed OPA and run [trivy-checks](https://github.com/aquasecurity/trivy-checks) (MIT) for Dockerfiles and Kubernetes. Native Go rules cover what it lacks: Compose, for which Trivy publishes no rules, and the RBAC path, which needs joins across files. `rules.Provider` is the seam for replacing the engine.

| Alternative | Why not |
|---|---|
| Native Go only | Rewrites rules that already exist |
| OPA for everything | Joins across files are hard to test and debug in Rego |
| kubescape/regolibrary | Kubernetes only; some rules need its own built-ins |
| Kyverno or CEL | Kubernetes only; a second policy engine |

- **Tradeoffs.** A larger binary, two kinds of rule, and an input format that Trivy can change.

### ADR-004: Embedded rules, verified updates

- **Decision.** The binary contains a pinned bundle. Only `warden rules update` uses the network. It checks the SHA-256 digest and compiles the bundle before installing it, and writes the pointer file last, so an interrupted update leaves the old rules active.
- **Rejected.** Downloading at scan time: it breaks offline CI and makes results depend on the day. Falling back to the embedded rules when an install is damaged: results would change unnoticed, so this is an error.
- **Tradeoffs.** Embedded rules age until the next release. An update can add rules that fail a pipeline; `--ref sha256:...` pins one version.

### ADR-005: Imported rules are sandboxed, and their failures are findings

- **Decision.** Every OPA built-in that depends on the network, environment, clock or randomness is removed, so a compromised bundle cannot send scanned content anywhere. If a rule fails with a conflict on a file, Warden reports it as a finding at that rule's severity.
- **Rejected.** Dropping the failed rule, which is a gate bypass. Failing the whole scan, which hides every other finding.
- **Tradeoffs.** A malicious bundle could still hide or invent findings.

### ADR-006: A fixed list of 13 Kubernetes rules

- **Context.** The bundle has about 170 Kubernetes rules. Many need live cluster data and would never fire on a manifest.
- **Decision.** An explicit list in `pkg/trivy/kubernetes.go`. An update that lacks one of them is refused.
- **Tradeoffs.** New upstream Kubernetes rules need a code change and a fixture. Dockerfile rules have no such list: all active ones run.

### ADR-007: Go maps for the RBAC path

- **Decision.** Index roles and bindings in maps keyed by kind, namespace and name.
- **Rejected.** A graph library. There is one path with a fixed shape, so it needs lookups, not a search.
- **Revisit when** there are several path types, or paths of unknown length.

### ADR-008: Missing references are listed, not gated

- **Decision.** A binding to a role outside the scanned files appears under `unresolved` and does not affect the gate.
- **Rejected.** Treating it as dangerous, which would flag almost every partial repository.
- **Tradeoffs.** The gate can pass although a path exists in another repository. The report says so.

### ADR-009: Separate exit codes for findings and errors

- **Decision.** 1 for findings, 2 for errors, so a pipeline can tell an insecure file from a broken scan.
- **Tradeoffs.** It broke pipelines that expected 1 on errors (v0.2.0).

### ADR-010: CI with minimal trust

- **Decision.** The `pull_request` trigger, a read-only token, no secrets, and actions pinned by commit SHA. Dependabot keeps the pins fresh. Fuzzing runs weekly rather than on each PR, where a random failure would block unrelated work.
- **Rejected.** `pull_request_target`, which runs with the base repository's privileges. Version tags, which can be moved. An admin bypass: the only committer could skip the gate.
- **Tradeoffs.** A newly published vulnerability can block an unrelated PR. A parser bug can stay on `main` for up to a week.

### ADR-011: Shared code in `pkg/`, web code in `internal/`

- **Decision.** Both programs call `pkg/scan`. Handlers and templates live in `internal/web`, which other modules cannot import.
- **Rejected.** `pkg/web`, which would publish handlers as an API. A separate scan service, which adds a network hop and a second deployment for no gain at this size.

### ADR-012: Server-rendered pages

- **Decision.** Go renders embedded templates, with one small script and no frontend build. Every page works without JavaScript.
- **Rejected.** A React frontend on another host: two origins, CORS and cross-site cookies.
- **Tradeoffs.** Less interactive. A richer client could use the `/v1` API later.

### ADR-013: Lambda behind a Cloudflare Worker

- **Context.** Traffic is low and bursty, and idle cost should be near zero.
- **Decision.** AWS Lambda with a function URL, proxied by a Cloudflare Worker. The Worker is needed because a function URL rejects other host names, and Cloudflare's free plan cannot override the Host header. It also adds the origin secret.
- **Rejected.** Hosts with no free tier, or with slow cold starts. A public function URL without a check, which would skip the edge rate limit.
- **Tradeoffs.** Cold starts include compiling the OPA rules. In-memory state is per instance. A leaked origin secret would bypass Cloudflare until it is rotated.
- **Revisit when** traffic is steady; a small container would then be simpler and have no cold starts.

### ADR-014: Store nothing

- **Decision.** No uploads, reports or user records are stored. An earlier design kept reports in object storage for 30 days; it was dropped before launch.
- **Why.** History was not needed, and removing it removed whole classes of risk: access to other users' reports (IDOR), retention, deletion, and a long-lived storage credential.
- **Tradeoffs.** Users cannot return to a report.
- **If history is added later:** object metadata travels in HTTP headers, so file names must be encoded before they are stored there.

### ADR-015: Google sign-in and a stateless encrypted cookie

- **Decision.** OpenID Connect with PKCE through `go-oidc` and `x/oauth2`. The session is a `__Host-` cookie sealed with AES-256-GCM. The cookie name is the additional data, so a login cookie cannot be used as a session. User IDs are an HMAC of Google's subject.
- **Rejected.** Passwords. Access and refresh tokens, which need a database to revoke. A cookie that is only signed, which exposes the email address. Hand-written token verification.
- **Tradeoffs.** No revocation, which the 6-hour lifetime bounds.

### ADR-016: Refuse early, and hold the slot until work stops

- **Decision.** Over the concurrency cap, scans get 503 immediately. After a timeout the user gets an answer, but the goroutine keeps its slot until it finishes, so the cap bounds real CPU use. Multipart bodies are read part by part into memory.
- **Rejected.** A queue, which holds requests open until Lambda's timeout. Freeing the slot on timeout. `ParseMultipartForm`, which spills large files to disk.
- **Tradeoffs.** Bursts see 503s. A rejected file still uses one of the user's 10 scans.

### ADR-017: Secrets from Parameter Store at startup

- **Decision.** Read once with the AWS SDK. A missing or short secret stops startup.
- **Rejected.** Lambda environment variables, which anyone who can read the function's configuration can see.
- **Tradeoffs.** About ten extra modules, and one call per cold start. A rotated secret applies only to new instances.

### ADR-018: Manual infrastructure, automated code deploys

- **Decision.** Infrastructure is created by hand once. Code is deployed by GitHub Actions with OIDC, through versions and an alias.
- **Rejected.** Stored AWS keys. Deploying `$LATEST`, which leaves nothing to roll back to. Terraform, for now.
- **Tradeoffs.** Infrastructure can drift and is not reviewed in pull requests. Rollback covers only what `/healthz` checks. The trust policy uses GitHub's immutable subject (with repository IDs), so a repository recreated under the same name cannot assume the role.

### ADR-019: No LLM features

- **Decision.** Warden stays deterministic: a gate must give the same answer twice.
- **Rejected.** LLM triage of findings. It needs redaction, prompt-injection defences and key handling, which are a project of their own.

### Dependencies

A new direct dependency needs a reason the standard library does not cover.

| Dependency | Used for |
|---|---|
| `moby/buildkit` | Dockerfile parser |
| `gopkg.in/yaml.v3` | YAML syntax tree with line numbers |
| `open-policy-agent/opa` | Runs Rego rules |
| `mvdan.cc/sh/v3` | Shell parser behind `sh.parse_commands` |
| `spf13/cobra` | CLI commands and flags |
| `coreos/go-oidc/v3`, `golang.org/x/oauth2` | Google sign-in |
| `aws/aws-sdk-go-v2` | Parameter Store |

## 8. Known limitations

**Dockerfile and Compose**

- Variables are not resolved. In Compose, an unresolved `privileged` or `read_only` is reported as insecure, but an unresolved `user` or resource limit passes as set. The same holds for `USER $VAR` in a Dockerfile.
- Compose `extends`, `include` and override files are not followed.
- RULE-002 reports a Compose service without `user`, even if its image sets a non-root user.

**Kubernetes**

- Any added capability, from `NET_BIND_SERVICE` to `ALL`, is MEDIUM (KSV-0022). Only `SYS_ADMIN`, by that exact name, is HIGH and fails the default gate.
- Only the exact path `/var/run/docker.sock` is HIGH. Other routes to the socket are reported as a hostPath volume (MEDIUM).
- A missing namespace counts as `default`, although `kubectl -n` can change it.
- RULE-008 does not follow bindings to groups such as `system:serviceaccounts`. It does not report `pods/exec`, updating workloads, or `bind`, `escalate` and `impersonate` without wildcards. Aggregated ClusterRoles are listed as unresolved.
- JSON files in a folder are skipped and listed, although kubectl applies them.

**Load**

- Imported rules cost rules × objects, and each scan gives them 30 s in total. Measured on 2026-12-20: 1,000 one-pod files took 0.5 s; 8,000 pods with 8,000 bindings took 3.3 s and 190 MB.

**Possible next steps:** Terraform and cloud configuration, release binaries, a path from Service or Ingress to a privileged workload, and infrastructure as code for the web app.

## 9. Changing Warden

**Add a native rule**

1. Describe a concrete attack and its mitigation. Style-only rules are not accepted.
2. Implement `rules.Rule` in `pkg/rules/rule_NNN_*.go` and call `Register` in `init`. A duplicate ID panics at startup.
3. Add the same metadata to `rulesets/rules.json`.
4. Add positive and negative tests, and a fixture in `testdata/samples`. Mark expected findings with `# want: <rule ID>`; `TestSamples` checks rule IDs and lines.

**Add an imported Kubernetes rule:** add its ID to `kubernetesRules` and a sample that makes it fire.

**Add a file type:** add a parser with a fuzz target, a `TargetType`, a case in `scan.DetectType` and `scan.Parse`, and rules. `rules.Scan` refuses a target that has no rules.

**Run it locally**

```bash
go test -race ./...
go run ./cmd/warden scan testdata/samples/k8s.rbac-path
go run ./cmd/warden-web -dev    # http://localhost:8080, samples only
```

To sign in locally, add `-dev-google <client.json>` with a Google OAuth client file that only you can read.
