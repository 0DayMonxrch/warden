package scan

import (
	"testing"

	"github.com/0DayMonxrch/warden/pkg/trivy"
)

func TestDetectType(t *testing.T) {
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
		got, err := DetectType(tt.path, []byte(tt.data), "auto")
		if err != nil || string(got) != tt.want {
			t.Errorf("%s %q: got %q, %v; want %q", tt.path, tt.data, got, err, tt.want)
		}
	}
}

// A Dockerfile or manifest scanned without the imported rules would look cleaner than it is.
func TestRunRequiresImportedRules(t *testing.T) {
	for name, data := range map[string]string{
		"Dockerfile": "FROM alpine\n",
		"pod.yml":    "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n",
	} {
		sc, err := Parse(name, []byte(data), "auto")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Run(t.Context(), sc, nil); err == nil {
			t.Errorf("%s: scanned without imported rules", name)
		}
	}
}

func TestRun(t *testing.T) {
	engine, err := trivy.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		data   string
		engine *trivy.Engine
	}{
		"Dockerfile":         {"FROM alpine\n", engine},
		"docker-compose.yml": {"services: {a: {image: x, privileged: true}}\n", nil}, // no imported Compose rules
	} {
		sc, err := Parse(name, []byte(tt.data), "auto")
		if err != nil {
			t.Fatal(err)
		}
		rep, err := Run(t.Context(), sc, tt.engine)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(rep.Findings) == 0 {
			t.Errorf("%s: no findings", name)
		}
	}
}
