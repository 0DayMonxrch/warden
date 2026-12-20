package kubernetes

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"

func TestObjects(t *testing.T) {
	objs, err := ParseBytes([]byte(`# comment
apiVersion: v1
kind: ServiceAccount
metadata: {name: app, namespace: prod}
---
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: web
`), "k8s.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 {
		t.Fatalf("got %d objects, want 2", len(objs))
	}
	sa, web := objs[0], objs[1]
	if sa.APIVersion != "v1" || sa.Kind != "ServiceAccount" || sa.Namespace != "prod" || sa.Name != "app" || sa.File != "k8s.yml" || sa.Line != 2 {
		t.Errorf("service account = %+v", sa)
	}
	if web.Kind != "Pod" || web.Namespace != "" || web.Name != "web" || web.Line != 10 {
		t.Errorf("pod = %+v", web)
	}
}

// Expected values were recorded from kubectl 1.37:
// kubectl label --local --dry-run=client -f - -o json x=y
func TestValuesMatchKubectl(t *testing.T) {
	for in, want := range map[string]string{
		"yes": "true", "No": "false", "ON": "true", "off": "false", "y": "true", "N": "false",
		"'yes'": `"yes"`, "!!str yes": `"yes"`, "!!bool yes": "true", `!!bool "yes"`: "true", "yEs": `"yEs"`,
		"010": "8", "0o10": "8", "0x1F": "31", "0b11": "3", "1_000": "1000", "1e3": "1000", "00": "0", "-0": "0",
		"2001-01-01": `"2001-01-01"`, "190:20:30": `"190:20:30"`, "~": "null", `!!int "0"`: "0",
		"{on: 1}": `{"true":1}`, "{n: 1}": `{"false":1}`, "{5: x}": `{"5":"x"}`, "{0x10: x}": `{"16":"x"}`,
		"{2001-01-01: x}": `{"2001-01-01":"x"}`,
	} {
		t.Run(in, func(t *testing.T) {
			objs, err := ParseBytes([]byte(pod+"v: "+in+"\n"), "f")
			if err != nil {
				t.Fatal(err)
			}
			if got := contentJSON(t, objs[0], "v"); got != want {
				t.Errorf("got %s, want %s", got, want)
			}
		})
	}
}

// An anchored scalar used as both key and value must keep its boolean meaning as a value.
func TestSharedScalar(t *testing.T) {
	objs, err := ParseBytes([]byte(pod+"a: &t yes\nb: {*t : x}\nc: *t\n"), "f")
	if err != nil {
		t.Fatal(err)
	}
	if got := contentJSON(t, objs[0], "a") + contentJSON(t, objs[0], "c"); got != "truetrue" {
		t.Errorf("got %s, want truetrue", got)
	}
}

func TestListItems(t *testing.T) {
	for name, src := range map[string]string{
		"items on another kind":   "apiVersion: v1\nkind: Pod\nitems: [{apiVersion: v1, kind: Pod, metadata: {name: in}}]\n",
		"kind implied by PodList": "apiVersion: v1\nkind: PodList\nitems: [{metadata: {name: in}}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			objs, err := ParseBytes([]byte(src), "f")
			if err != nil {
				t.Fatal(err)
			}
			if len(objs) != 1 || objs[0].Kind != "Pod" || objs[0].Name != "in" {
				t.Fatalf("got %+v", objs)
			}
			// Rules read the content, not the Go fields.
			if got := contentJSON(t, objs[0], "kind"); got != `"Pod"` {
				t.Errorf("kind in content = %s", got)
			}
		})
	}
}

func TestNotManifest(t *testing.T) {
	for name, src := range map[string]string{
		"empty":          "",
		"helm values":    "image: nginx\n",
		"chart metadata": "apiVersion: v2\nname: chart\n",
		"sequence":       "- a\n",
		"custom tags":    "Resources: {A: !Ref B}\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseBytes([]byte(src), "f"); !errors.Is(err, ErrNotManifest) {
				t.Errorf("got %v, want ErrNotManifest", err)
			}
		})
	}
}

func TestRejects(t *testing.T) {
	for name, src := range map[string]string{
		"broken yaml":              "a: [\n",
		"helm template":            "apiVersion: v1\nkind: Pod\nmetadata: {{ .Values.m }}\n",
		"broken later document":    pod + "---\na: [\n",
		"mixed documents":          pod + "---\na: b\n",
		"duplicate key":            pod + "s: {privileged: true, privileged: false}\n",
		"duplicate after decoding": pod + "s: {on: 1, true: 2}\n",
		"binary key":               pod + "s: {!!binary cHJpdmlsZWdlZA==: true}\n",
		"binary top-level key":     "!!binary YXBpVmVyc2lvbg==: v1\nkind: Pod\n",
		"custom tag":               pod + "s: !foo yes\n",
		"null key":                 pod + "s: {~: x}\n",
		"not a number":             pod + "s: !!int abc\n",
		"infinity":                 pod + "s: .inf\n",
		"numeric apiVersion":       "apiVersion: 1\nkind: Pod\n",
		"empty kind":               "apiVersion: v1\nkind:\n",
		"nested list":              "apiVersion: v1\nkind: List\nitems: [{apiVersion: v1, kind: List, items: []}]\n",
		"list item without kind":   "apiVersion: v1\nkind: List\nitems: [{metadata: {name: x}}]\n",
		"items not a list":         "apiVersion: v1\nkind: List\nitems: {a: b}\n",
		"forged line metadata":     pod + "s: {__defsec_metadata: {startline: 1}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseBytes([]byte(src), "bad.yml")
			if err == nil || errors.Is(err, ErrNotManifest) {
				t.Fatalf("got %v, want a parse error", err)
			}
			if !strings.Contains(err.Error(), "bad.yml") {
				t.Errorf("error does not name the file: %v", err)
			}
		})
	}
}

func FuzzParseBytes(f *testing.F) {
	f.Add([]byte(pod + "spec: {containers: [{name: c, securityContext: {privileged: yes}}]}\n"))
	f.Add([]byte("x: &x {on: yes}\napiVersion: v1\nkind: PodList\nitems: [{<<: *x}]\n"))
	f.Add([]byte("apiVersion: v1\nkind: &k List\nitems: [*k]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		objs, err := ParseBytes(data, "f")
		if err != nil {
			return
		}
		for _, o := range objs {
			var content map[string]any
			if err := o.Node.Decode(&content); err != nil {
				t.Fatal(err)
			}
			if _, err := json.Marshal(content); err != nil {
				t.Fatal(err)
			}
			if content["kind"] != o.Kind || content["apiVersion"] != o.APIVersion {
				t.Errorf("fields %q %q differ from content %v", o.APIVersion, o.Kind, content)
			}
		}
		again, err := ParseBytes(data, "f")
		if err != nil || !reflect.DeepEqual(objs, again) {
			t.Errorf("second parse differs: %v", err)
		}
	})
}

func contentJSON(t *testing.T, o Object, key string) string {
	t.Helper()
	var content map[string]any
	if err := o.Node.Decode(&content); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(content[key])
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
