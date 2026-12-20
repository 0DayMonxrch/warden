package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const (
	privilegedPod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n    - {name: c, image: x, securityContext: {privileged: true}}\n"
	configMap     = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\n"
)

func writeFolder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestFolderScan(t *testing.T) {
	outside := writeFolder(t, map[string]string{"pod.yml": privilegedPod})
	dir := writeFolder(t, map[string]string{
		"z.yml":            privilegedPod,
		"a/pod.YAML":       "# later line than in z.yml, but still reported first\n" + privilegedPod,
		"config.yml":       configMap,
		"helm-values.yml":  "replicas: 2\n",
		"docker.yaml":      "services: {a: {image: x}}\n",
		"pod.json":         "{}",
		"notes.txt":        "not listed",
		"empty.yml":        "",
		"deep/er/conf.yml": configMap,
	})
	if err := os.Symlink(filepath.Join(outside, "pod.yml"), filepath.Join(dir, "link.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked-dir")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.yml"), 0o600); err != nil { // opening it would block
		t.Fatal(err)
	}

	// A folder named directly is followed even when it is a link, like a file.
	link := filepath.Join(t.TempDir(), "folder")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{dir, link} {
		target, err := loadTarget(t.Context(), []string{root}, "auto")
		if err != nil {
			t.Fatal(err)
		}
		rep, err := scanTarget(t.Context(), target, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		var skipped, files []string
		for _, s := range rep.FilesSkipped {
			rel, _ := filepath.Rel(root, s.File)
			skipped = append(skipped, rel)
		}
		want := []string{"docker.yaml", "empty.yml", "helm-values.yml", "link.yml", "linked-dir", "pipe.yml", "pod.json"}
		if !slices.Equal(skipped, want) {
			t.Errorf("skipped %v, want %v", skipped, want)
		}

		for _, f := range rep.Findings {
			if f.RuleID == "KSV-0017" {
				rel, _ := filepath.Rel(root, f.TargetFile)
				files = append(files, rel)
			}
		}
		if want := []string{"a/pod.YAML", "z.yml"}; !slices.Equal(files, want) {
			t.Errorf("privileged pods found in %v, want %v", files, want)
		}
		if out := rep.ToHumanReadable(); !strings.Contains(out, "pod.json: JSON") {
			t.Errorf("text report does not list skipped files:\n%s", out)
		}
	}
}

// Each of these must fail the scan. A clean result would let a bad manifest pass the gate.
func TestFolderScanFails(t *testing.T) {
	many := map[string]string{}
	for i := range maxFolderFiles + 1 {
		many[fmt.Sprintf("%d.yml", i)] = configMap
	}
	// Small files that each expand to just under the limit for one file.
	bombs := map[string]string{}
	for i := range 8 {
		bombs[fmt.Sprintf("%d.yml", i)] = configMap + "data:\n  a: &a [" + strings.Repeat("x,", 1000) + "]\n  b: [" + strings.Repeat("*a,", 190) + "]\n"
	}
	for name, tt := range map[string]struct {
		files map[string]string
		args  []string
		want  string
	}{
		"no manifests":       {map[string]string{"a.yml": "x: 1\n"}, nil, "no Kubernetes manifests"},
		"broken YAML":        {map[string]string{"a.yml": configMap, "b.yml": "a: {{ .Values.x }}\n"}, nil, "b.yml"},
		"too many files":     {many, nil, "more than"},
		"file too large":     {map[string]string{"a.yml": configMap + "#" + strings.Repeat("a", maxInputSize)}, nil, "exceeds"},
		"too much content":   {bombs, nil, "too large"},
		"folder as Compose":  {map[string]string{"a.yml": configMap}, []string{"--type", "compose"}, "folder"},
		"finding under --ci": {map[string]string{"a.yml": configMap, "b/c.yml": privilegedPod}, []string{"--ci"}, "CI gate failed"},
	} {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"scan", writeFolder(t, tt.files), "-o", t.TempDir()}, tt.args...)
			if err := run(t, args...); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got error %v, want one containing %q", err, tt.want)
			}
		})
	}
}
