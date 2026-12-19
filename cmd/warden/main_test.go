package main

import (
	"bytes"
	"os"
	"path/filepath"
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

// A nil error is exit 0: the CI gate passed.
func TestScanGate(t *testing.T) {
	fixture := func(name string) string { return filepath.Join("..", "..", "testdata", name) }
	for _, tt := range []struct {
		file     string
		args     []string
		wantPass bool
	}{
		{"docker-compose.secure.yml", []string{"--ci", "-s", "LOW"}, true},
		{"docker-compose.vulnerable.yml", []string{"--ci"}, false},
		{"docker-compose.vulnerable.yml", nil, true},
		{"docker-compose.bypass.yml", []string{"--ci", "-s", "CRITICAL"}, false},
		{"kubernetes-pod.yml", []string{"--ci"}, false},
		{"Dockerfile.vulnerable", []string{"--ci"}, false},
	} {
		args := append([]string{"scan", fixture(tt.file), "-o", t.TempDir()}, tt.args...)
		if err := run(t, args...); (err == nil) != tt.wantPass {
			t.Errorf("%v: pass = %t, want %t (err: %v)", args, err == nil, tt.wantPass, err)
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
	if err := run(t, "parse", filepath.Join("..", "..", "testdata", "Dockerfile.sample"), "-o", notDir); err == nil {
		t.Error("write failure was swallowed")
	}
}

// Minimal CI containers often have no HOME. Nothing can be installed there, so the
// embedded rules apply.
func TestScanWithoutConfigDir(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	target, err := loadTarget([]string{filepath.Join("..", "..", "testdata", "samples", "Dockerfile.go-service")}, "auto")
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
