package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) error {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir()) // ignore rules installed by the developer
	cmd := newRootCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	return cmd.Execute()
}

func TestScanGate(t *testing.T) {
	fixture := func(name string) string { return filepath.Join("..", "..", "testdata", name) }
	for _, tt := range []struct {
		file     string
		args     []string
		wantPass bool
	}{
		{"docker-compose.secure.yml", []string{"--ci", "-s", "LOW"}, true},
		{"samples/compose.web-stack.yml", []string{"--ci"}, false},
		{"samples/compose.web-stack.yml", nil, true},
		{"docker-compose.bypass.yml", []string{"--ci", "-s", "CRITICAL"}, false},
		{"samples/k8s.node-agent.yml", []string{"--ci"}, false},
		{"samples/k8s.disguised.yml", []string{"--ci"}, false},
		{"samples/k8s.secure-web.yml", []string{"--ci", "-s", "LOW"}, true},
		{"samples/k8s.rbac-path", []string{"--ci"}, false},
		{"samples/k8s.rbac-path/1-deployment.yml", []string{"--ci", "-s", "LOW"}, true}, // harmless alone
		{"samples/Dockerfile.python-careless", []string{"--ci"}, false},
	} {
		args := append([]string{"scan", fixture(tt.file), "-o", t.TempDir()}, tt.args...)
		want := exitFindings
		if tt.wantPass {
			want = 0
		}
		if err := run(t, args...); exitCode(err) != want {
			t.Errorf("%v: exit %d, want %d (err: %v)", args, exitCode(err), want, err)
		}
	}
}

// A scan that could not finish must not look like a clean scan or like a finding.
func TestErrorExitCode(t *testing.T) {
	vulnerable := filepath.Join("..", "..", "testdata", "samples", "k8s.node-agent.yml")
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.yml")
	if err := os.WriteFile(broken, []byte("apiVersion: v1\nkind: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"missing file":        {"scan", "--ci", filepath.Join(dir, "missing.yml")},
		"broken file":         {"scan", "--ci", broken},
		"folder with broken":  {"scan", "--ci", dir},
		"invalid threshold":   {"scan", "--ci", "-s", "SEVERE", vulnerable},
		"unknown flag":        {"scan", "--cii", vulnerable},
		"unknown command":     {"scna", vulnerable},
		"report not writable": {"scan", "--ci", "-o", broken, vulnerable}, // findings exist, but the report was lost
	} {
		if !slices.Contains(args, "-o") && args[0] == "scan" {
			args = append(args, "-o", t.TempDir())
		}
		if err := run(t, args...); exitCode(err) != exitError {
			t.Errorf("%s: exit %d, want %d (err: %v)", name, exitCode(err), exitError, err)
		}
	}
}

func TestInputSizeLimit(t *testing.T) {
	big := filepath.Join(t.TempDir(), "compose.yml")
	data := append([]byte("services: {app: {image: x}}\n#"), bytes.Repeat([]byte("a"), 11<<20)...)
	if err := os.WriteFile(big, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(t, "scan", big, "-o", t.TempDir()); err == nil {
		t.Error("oversized input accepted")
	}
}

func TestParseReportsWriteFailure(t *testing.T) {
	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(t, "parse", filepath.Join("..", "..", "testdata", "samples", "Dockerfile.go-service"), "-o", notDir); err == nil {
		t.Error("write failure was swallowed")
	}
}

// Minimal CI containers often have no HOME. Nothing can be installed there, so the
// embedded rules apply.
func TestScanWithoutConfigDir(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	target, err := loadTarget(t.Context(), []string{filepath.Join("..", "..", "testdata", "samples", "Dockerfile.go-service")}, "auto")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := scanTarget(t.Context(), target, "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ruleset == "" {
		t.Error("imported rules were not used")
	}
}

func TestDetectTargetType(t *testing.T) {
	const pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"
	for _, tt := range []struct {
		path, data, want string
	}{
		{"app.yml", pod, "Kubernetes"},
		{"<stdin>", pod, "Kubernetes"},
		{"app.yml", "services: {a: {image: x}}\n", "docker-compose.yml"},
		{"<stdin>", "services: {a: {image: x}}\n", "docker-compose.yml"},
		{"<stdin>", "FROM alpine\n", "Dockerfile"},
		// kubectl would apply these, so a Compose scan must not hide the Pod.
		{"docker-compose.yml", pod, "Kubernetes"},
		{"app.yml", pod + "services: {a: {image: x}}\n", "Kubernetes"},
		// A broken manifest must fail as a manifest.
		{"app.yml", pod + "a: 1\na: 2\n", "Kubernetes"},
	} {
		got, err := detectTargetType(tt.path, []byte(tt.data), "auto")
		if err != nil || string(got) != tt.want {
			t.Errorf("%s %q: got %q, %v; want %q", tt.path, tt.data, got, err, tt.want)
		}
	}
}

// Secret values must not reach parsed-output.json or the terminal.
func TestParseOmitsSecretValues(t *testing.T) {
	src := filepath.Join(t.TempDir(), "secret.yml")
	if err := os.WriteFile(src, []byte("apiVersion: v1\nkind: Secret\nmetadata: {name: db}\nstringData: {password: hunter2}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := loadTarget(t.Context(), []string{src}, "auto")
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{target.json, target.text} {
		if !strings.Contains(out, "db") || strings.Contains(out, "hunter2") {
			t.Errorf("unexpected output: %s", out)
		}
	}
}
