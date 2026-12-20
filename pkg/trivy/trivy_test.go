package trivy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/0DayMonxrch/warden/pkg/parser/dockerfile"
	"github.com/0DayMonxrch/warden/pkg/parser/kubernetes"
	"github.com/0DayMonxrch/warden/pkg/rules"
)

const ruleTemplate = `# METADATA
# title: Test rule
# scope: package
# custom:
#   id: %s
#   severity: %s
#   recommended_action: fix it
package builtin.dockerfile.%s

import rego.v1

deny contains res if {
	%s
	res := result.new("hit", input.Stages[0].Commands[0])
}
`

func rule(id, severity, body string) string {
	return fmt.Sprintf(ruleTemplate, id, severity, strings.ReplaceAll(id, "-", ""), body)
}

// makeBundle adds stubs for the Kubernetes rules every bundle must have.
func makeBundle(t *testing.T, modules ...string) []byte {
	t.Helper()
	for id := range kubernetesRules {
		stub := strings.Replace(rule(id, "LOW", "false"), "builtin.dockerfile", "builtin.kubernetes", 1)
		modules = append(modules, stub)
	}
	return packBundle(t, modules...)
}

func packBundle(t *testing.T, modules ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i, m := range modules {
		hdr := &tar.Header{Name: fmt.Sprintf("policies/docker/policies/r%d.rego", i), Mode: 0o600, Size: int64(len(m)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func evaluate(t *testing.T, e *Engine, src string) []rules.Finding {
	t.Helper()
	parsed, err := dockerfile.ParseBytes([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := e.Evaluate(context.Background(), &rules.ScanContext{TargetType: rules.TargetDockerfile, Dockerfile: parsed})
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

func TestEmbeddedRules(t *testing.T) {
	e, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const healthy = "\nHEALTHCHECK CMD true\n"
	for _, tt := range []struct{ name, src, want string }{
		{"clean", "FROM alpine:3.19" + healthy, ""},
		{"latest tag", "FROM alpine:latest" + healthy, "DS-0001@1"},
		{"ssh port", "FROM alpine:3.19\nEXPOSE 22" + healthy, "DS-0004@2"},
		{"secret in env", "FROM alpine:3.19\nENV DB_PASSWORD=x" + healthy, "DS-0031@2"},
		{"no healthcheck", "FROM alpine:3.19\n", "DS-0026@0"},
		{"global arg before FROM", "ARG V=3.19\nFROM alpine:${V}" + healthy, ""},
		{"sudo in heredoc", "FROM alpine:3.19\nRUN <<EOF\nsudo id\nEOF" + healthy, "DS-0010@2"},
		// Rules skip values they cannot convert; that must not abort the scan.
		{"variable port", "FROM alpine:3.19\nEXPOSE ${PORT}" + healthy, ""},
		// Valid Dockerfile that makes DS-0001 itself fail. The other rules must still report.
		{"rule that cannot be evaluated", "ARG T=1\nARG T=2\nFROM alpine:$T\nEXPOSE 22" + healthy, "DS-0001@0,DS-0004@4"},
		{"command the shell parser rejects", "FROM alpine:3.19\nRUN if ( {" + healthy, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, f := range evaluate(t, e, tt.src) {
				got = append(got, fmt.Sprintf("%s@%d", f.RuleID, f.Line))
				if f.RuleName == "" || f.Message == "" || f.Mitigation == "" || f.Severity.Level() == 0 {
					t.Errorf("incomplete finding: %+v", f)
				}
			}
			slices.Sort(got)
			if s := strings.Join(got, ","); s != tt.want {
				t.Errorf("got %q, want %q", s, tt.want)
			}
		})
	}
}

func TestBundleRejected(t *testing.T) {
	for name, b := range map[string][]byte{
		"not an archive":      []byte("x"),
		"no rules":            makeBundle(t),
		"no Kubernetes rules": packBundle(t, rule("T-1", "LOW", "true")),
		"syntax error":        makeBundle(t, "package builtin.dockerfile.X\n!"),
		"unknown severity":    makeBundle(t, rule("T-1", "SEVERE", "true")),
		"missing metadata":    makeBundle(t, "package builtin.dockerfile.X\nimport rego.v1\ndeny contains 1 if true\n"),
		"duplicate rule ID":   makeBundle(t, rule("T-1", "LOW", "true"), strings.Replace(rule("T-1", "LOW", "true"), "dockerfile.T1", "dockerfile.T2", 1)),
		// A rule must not be able to reach the network or read the environment.
		"http.send":   makeBundle(t, rule("T-1", "LOW", `http.send({"method": "get", "url": "http://127.0.0.1"})`)),
		"dns lookup":  makeBundle(t, rule("T-1", "LOW", `net.lookup_ip_addr("localhost")`)),
		"opa.runtime": makeBundle(t, rule("T-1", "LOW", "opa.runtime()")),
	} {
		if _, err := newEngine(b, Source{}); err == nil {
			t.Errorf("%s: want error, got nil", name)
		}
	}
}

func TestMalformedResultFailsScan(t *testing.T) {
	src := strings.Replace(rule("T-1", "LOW", "true"), `result.new("hit", input.Stages[0].Commands[0])`, "1", 1)
	e, err := newEngine(makeBundle(t, src), Source{})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := dockerfile.ParseBytes([]byte("FROM x\n"))
	if _, err := e.Evaluate(context.Background(), &rules.ScanContext{TargetType: rules.TargetDockerfile, Dockerfile: parsed}); err == nil {
		t.Error("a rule hit that cannot be read was dropped")
	}
}

func digestOf(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

// registry serves one bundle. advertised is the digest the manifest claims for it.
func registry(t *testing.T, bundle []byte, advertised string) (*Client, string) {
	t.Helper()
	manifest := fmt.Sprintf(`{"schemaVersion":2,"layers":[{"mediaType":%q,"digest":%q,"size":%d}],
		"annotations":{"org.opencontainers.image.version":"9.9.9"}}`, layerMediaType, advertised, len(bundle))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /token", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"token":"t"}`) })
	mux.HandleFunc("GET /v2/"+repository+"/manifests/{ref}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, manifest)
	})
	mux.HandleFunc("GET /v2/"+repository+"/blobs/{digest}", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bundle) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &Client{BaseURL: srv.URL, HTTP: srv.Client()}, digestOf([]byte(manifest))
}

func TestUpdateThenLoad(t *testing.T) {
	dir := t.TempDir()
	b := makeBundle(t, rule("T-1", "HIGH", "true"))
	client, manifestDigest := registry(t, b, digestOf(b))

	src, err := Update(context.Background(), client, manifestDigest, dir)
	if err != nil {
		t.Fatal(err)
	}
	if src.Version != "9.9.9" || src.Digest != digestOf(b) || src.Manifest != manifestDigest {
		t.Errorf("source = %+v", src)
	}
	e, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := evaluate(t, e, "FROM x\n"); len(got) != 1 || got[0].RuleID != "T-1" || got[0].Line != 1 {
		t.Errorf("updated rules not used: %+v", got)
	}
}

// A failed update must leave the working rules in place.
func TestUpdateRejected(t *testing.T) {
	good := makeBundle(t, rule("T-1", "HIGH", "true"))
	broken := makeBundle(t, "not rego")
	for _, tt := range []struct {
		name            string
		bundle          []byte
		advertised, ref string
	}{
		{"tampered bundle", good, digestOf([]byte("other")), "2"},
		{"rules do not compile", broken, digestOf(broken), "2"},
		{"manifest does not match pinned digest", good, digestOf(good), digestOf([]byte("pin"))},
		{"ref escapes the URL path", good, digestOf(good), "../../token"},
		{"digest escapes the rules directory", good, "sha256:../../x", "2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			c, _ := registry(t, good, digestOf(good))
			if _, err := Update(context.Background(), c, "2", dir); err != nil {
				t.Fatal(err)
			}
			c, _ = registry(t, tt.bundle, tt.advertised)
			if _, err := Update(context.Background(), c, tt.ref, dir); err == nil {
				t.Fatal("want error, got nil")
			}
			if e, err := Load(dir); err != nil || e.Source().Digest != digestOf(good) {
				t.Errorf("previous rules lost: %v", err)
			}
		})
	}
}

// Falling back to the embedded rules here would hide the damage from the user.
func TestCorruptInstallFails(t *testing.T) {
	dir := t.TempDir()
	b := makeBundle(t, rule("T-1", "HIGH", "true"))
	c, _ := registry(t, b, digestOf(b))
	if _, err := Update(context.Background(), c, "2", dir); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.tar.gz"))
	if len(files) != 1 {
		t.Fatalf("installed bundles: %v", files)
	}
	if err := os.WriteFile(files[0], makeBundle(t, rule("T-2", "LOW", "true")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("modified bundle was loaded")
	}
}

func FuzzEvaluate(f *testing.F) {
	e, err := Load(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("ARG V=1\nFROM alpine:$V AS b\nONBUILD RUN id\nRUN [\"sh\"]\nRUN <<EOF\nid\nEOF\nCOPY a b c\nEXPOSE 70000\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := dockerfile.ParseBytes(data)
		if err != nil {
			return
		}
		if _, err := e.Evaluate(context.Background(), &rules.ScanContext{TargetType: rules.TargetDockerfile, Dockerfile: parsed}); err != nil {
			t.Error(err)
		}
	})
}

// KSV-0041 spells its mitigation key differently from the other rules.
func TestKubernetesFindingsComplete(t *testing.T) {
	e, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	objs, err := kubernetes.ParseBytes([]byte(`apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: r}
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs:
      - get
`), "role.yml")
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Evaluate(t.Context(), &rules.ScanContext{TargetType: rules.TargetKubernetes, Kubernetes: objs})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %+v, want one finding", got)
	}
	f := got[0]
	if f.RuleID != "KSV-0041" || f.TargetFile != "role.yml" || f.Line != 5 || f.EndLine != 8 || f.Mitigation == "" || f.Message == "" {
		t.Errorf("finding = %+v", f)
	}
}

func FuzzEvaluateKubernetes(f *testing.F) {
	e, err := LoadEmbedded()
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range []string{"k8s.node-agent.yml", "k8s.rbac.yml", "k8s.disguised.yml"} {
		src, err := os.ReadFile(filepath.Join("..", "..", "testdata", "samples", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(src)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		objs, err := kubernetes.ParseBytes(data, "f")
		if err != nil {
			return
		}
		if _, err := e.Evaluate(context.Background(), &rules.ScanContext{TargetType: rules.TargetKubernetes, Kubernetes: objs}); err != nil {
			t.Error(err)
		}
	})
}
