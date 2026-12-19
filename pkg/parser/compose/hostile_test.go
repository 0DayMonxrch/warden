package compose

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseRejects(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("a0: &a0 [x,x,x,x,x,x,x,x,x,x]\n")
	for i := 1; i < 10; i++ {
		ref := fmt.Sprintf("*a%d,", i-1)
		fmt.Fprintf(&bomb, "a%d: &a%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(ref, 10), ","))
	}
	bomb.WriteString("services: {app: {image: x}}\n")

	for name, src := range map[string]string{
		"empty":               "",
		"kubernetes manifest": "apiVersion: v1\nkind: Pod\n",
		"services not a map":  "services: [a]\n",
		"service not a map":   "services: {app: [a]}\n",
		"duplicate key":       "services:\n  app:\n    privileged: true\n    privileged: false\n",
		"self-referencing":    "services:\n  app: &a\n    <<: *a\n",
		"alias bomb":          bomb.String(),
		"bad later document":  "services: {app: {image: x}}\n---\nservices: [\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseBytes([]byte(src)); err == nil {
				t.Error("want error, got nil")
			}
		})
	}
}

func TestMergePrecedence(t *testing.T) {
	parsed, err := ParseBytes([]byte(`x-a: &a {image: a, user: "1"}
x-b: &b {image: b, user: "2", mem_limit: 1g}
services:
  app:
    <<: [*a, *b]
    image: own
`))
	if err != nil {
		t.Fatal(err)
	}
	// Explicit key beats merged; earlier merge source beats later.
	svc := parsed.Services[0]
	if svc.Image != "own" || svc.User != "1" || svc.MemLimit != "1g" {
		t.Errorf("image=%q user=%q mem=%q", svc.Image, svc.User, svc.MemLimit)
	}
}

func TestVolumeReadOnlyMode(t *testing.T) {
	parsed, err := ParseBytes([]byte("services: {app: {volumes: ['/a:/b:rprivate,ro', '/a:/b:zero']}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v := parsed.Services[0].Volumes; !v[0].ReadOnly || v[1].ReadOnly {
		t.Errorf("read-only flags = %v, %v; want true, false", v[0].ReadOnly, v[1].ReadOnly)
	}
}

func FuzzParseBytes(f *testing.F) {
	f.Add([]byte("services: {app: {image: x, volumes: ['/a:/b']}}"))
	f.Add([]byte("x: &x {privileged: true}\nservices: {app: {<<: *x}}\n---\nservices: {b: *x}"))
	f.Add([]byte("services: &s {app: *s}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseBytes(data)
		if err != nil {
			return
		}
		if _, err := parsed.ToJSON(); err != nil {
			t.Error(err)
		}
		_ = parsed.ToHumanReadable()
	})
}
