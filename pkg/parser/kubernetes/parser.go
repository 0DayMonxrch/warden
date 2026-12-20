// Package kubernetes parses Kubernetes manifests into objects that keep their line numbers.
package kubernetes

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/0DayMonxrch/warden/pkg/parser/yamltree"
)

// ErrNotManifest reports valid YAML that holds no Kubernetes object, such as Helm values.
// A folder scan skips such files; every other error must fail the scan.
var ErrNotManifest = errors.New("not a Kubernetes manifest")

// Object is one Kubernetes object.
type Object struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"` // as written; empty if not set
	Name       string `json:"name"`
	File       string `json:"file"`
	Line       int    `json:"line"`

	// Node is the object's content with aliases expanded and scalars converted as kubectl
	// does. Decoding it gives the values the cluster would receive.
	Node *yaml.Node `json:"-"`
}

// Group returns the API group, which is empty for core kinds such as Pod.
func (o Object) Group() string {
	if group, _, ok := strings.Cut(o.APIVersion, "/"); ok {
		return group
	}
	return ""
}

// Lookup follows a path of keys from the top of the object. It returns nil if one is missing.
func (o Object) Lookup(path ...string) *yaml.Node {
	n := o.Node
	for _, key := range path {
		if n = lookup(n, key); n == nil {
			return nil
		}
	}
	return n
}

// ParseBytes returns every object in data, including those inside lists.
func ParseBytes(data []byte, file string) ([]Object, error) {
	objs, err := parse(data, file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return objs, nil
}

func parse(data []byte, file string) ([]Object, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	res := &yamltree.Resolver{}
	var manifests []*yaml.Node
	otherLine := 0 // first document that is not a manifest

	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid YAML (templates must be rendered first): %w", err)
		}
		if len(doc.Content) == 0 || doc.Content[0].Tag == "!!null" {
			continue
		}
		root, err := res.Resolve(doc.Content[0])
		if err != nil {
			return nil, err
		}
		ok, err := isManifest(root)
		if err != nil {
			return nil, err
		}
		if ok {
			manifests = append(manifests, root)
		} else if otherLine == 0 {
			otherLine = root.Line
		}
	}

	if len(manifests) == 0 {
		return nil, ErrNotManifest
	}
	// Skipping one document of a manifest file would hide it from the report.
	if otherLine != 0 {
		return nil, fmt.Errorf("line %d: document has no apiVersion and kind", otherLine)
	}

	var objs []Object
	for _, root := range manifests {
		if err := normalize(root); err != nil {
			return nil, err
		}
		found, err := expand(root, file)
		if err != nil {
			return nil, err
		}
		objs = append(objs, found...)
	}
	return objs, nil
}

func isManifest(root *yaml.Node) (bool, error) {
	if root.Kind != yaml.MappingNode {
		return false, nil
	}
	for i := 0; i < len(root.Content); i += 2 {
		// kubectl decodes such a key, so it could spell apiVersion and look like another file.
		if root.Content[i].Tag == "!!binary" {
			return false, fmt.Errorf("line %d: binary mapping key", root.Content[i].Line)
		}
	}
	return lookup(root, "apiVersion") != nil && lookup(root, "kind") != nil, nil
}

// expand returns root as an object, or its items if it is a list. Like kubectl, it treats
// any object with "items" as a list, whatever its kind.
func expand(root *yaml.Node, file string) ([]Object, error) {
	list, err := newObject(root, file)
	if err != nil {
		return nil, err
	}
	items := lookup(root, "items")
	if items == nil {
		return []Object{list}, nil
	}
	if items.Kind != yaml.SequenceNode && items.Tag != "!!null" {
		return nil, fmt.Errorf("line %d: items is not a list", items.Line)
	}

	objs := make([]Object, 0, len(items.Content))
	for _, item := range items.Content {
		if item.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("line %d: list item is not an object", item.Line)
		}
		if lookup(item, "items") != nil {
			return nil, fmt.Errorf("line %d: list inside a list", item.Line)
		}
		// kubectl takes a missing kind from the list: PodList holds Pods.
		if kind := strings.TrimSuffix(list.Kind, "List"); kind != "" && lookup(item, "kind") == nil {
			item = withType(item, list.APIVersion, kind)
		}
		obj, err := newObject(item, file)
		if err != nil {
			return nil, err
		}
		objs = append(objs, obj)
	}
	return objs, nil
}

func newObject(n *yaml.Node, file string) (Object, error) {
	obj := Object{File: file, Line: n.Line, Node: n}
	for key, dst := range map[string]*string{"apiVersion": &obj.APIVersion, "kind": &obj.Kind} {
		val := lookup(n, key)
		if val == nil || val.Tag != "!!str" || val.Value == "" {
			return obj, fmt.Errorf("line %d: %s must be a non-empty string", n.Line, key)
		}
		*dst = val.Value
	}
	if meta := lookup(n, "metadata"); meta != nil {
		if name := lookup(meta, "name"); name != nil {
			obj.Name = name.Value
		}
		if ns := lookup(meta, "namespace"); ns != nil && ns.Tag != "!!null" {
			obj.Namespace = ns.Value
		}
	}
	return obj, nil
}

// withType returns a copy of item with the given type. It does not change item, which an
// alias may share.
func withType(item *yaml.Node, apiVersion, kind string) *yaml.Node {
	str := func(s string) *yaml.Node {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Line: item.Line}
	}
	out := *item
	out.Content = []*yaml.Node{str("apiVersion"), str(apiVersion), str("kind"), str(kind)}
	for i := 0; i < len(item.Content); i += 2 {
		if item.Content[i].Value != "apiVersion" {
			out.Content = append(out.Content, item.Content[i], item.Content[i+1])
		}
	}
	return &out
}

// lookup returns the value of key in a mapping, or nil.
func lookup(n *yaml.Node, key string) *yaml.Node {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
