package kubernetes

import (
	"fmt"
	"math"

	"gopkg.in/yaml.v3"
)

// metadataKey is where trivy-checks rules look up the lines of an object.
const metadataKey = "__defsec_metadata"

// normalize converts the scalars below n to the values kubectl would send. kubectl follows
// YAML 1.1, where "yes" is true, but yaml.v3 reads it as a string. A rule testing
// "privileged == true" would then miss "privileged: yes".
//
// Scalars are replaced, not changed in place: an alias can share one between a key and a value.
func normalize(n *yaml.Node) error {
	switch n.Kind {
	case yaml.SequenceNode:
		for i := range n.Content {
			if err := normalizeValue(n, i); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			key, err := scalar(n.Content[i])
			if err != nil {
				return err
			}
			if key.Tag == "!!null" {
				return fmt.Errorf("line %d: mapping key is null", key.Line)
			}
			key.Tag = "!!str" // JSON keys are strings
			if key.Value == metadataKey {
				return fmt.Errorf("line %d: reserved key %q", key.Line, metadataKey)
			}
			// The resolver compared keys as written; "on" and "true" only collide now.
			if seen[key.Value] {
				return fmt.Errorf("line %d: duplicate key %q", key.Line, key.Value)
			}
			seen[key.Value] = true
			n.Content[i] = key
			if err := normalizeValue(n, i+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func normalizeValue(parent *yaml.Node, i int) error {
	child := parent.Content[i]
	if child.Kind != yaml.ScalarNode {
		return normalize(child)
	}
	converted, err := scalar(child)
	if err != nil {
		return err
	}
	parent.Content[i] = converted
	return nil
}

// scalar returns a copy of n with its tag and value in canonical form.
func scalar(n *yaml.Node) (*yaml.Node, error) {
	out := *n
	out.Style = 0
	tag := n.ShortTag()
	if b, ok := yaml11Bool(n.Value); ok && (tag == "!!bool" || tag == "!!str" && n.Style == 0) {
		out.Tag, out.Value = "!!bool", b
		return &out, nil
	}

	switch tag {
	case "!!str", "!!timestamp": // kubectl keeps dates as text
		out.Tag = "!!str"
		return &out, nil
	case "!!null":
		out.Tag, out.Value = tag, "null"
		return &out, nil
	case "!!bool", "!!int", "!!float":
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, err
		}
		if f, ok := v.(float64); ok && (math.IsInf(f, 0) || math.IsNaN(f)) {
			return nil, fmt.Errorf("line %d: %s has no JSON form", n.Line, n.Value)
		}
		out.Tag, out.Value = tag, fmt.Sprint(v)
		return &out, nil
	}
	// kubectl decodes !!binary and ignores unknown tags, so either could disguise a value.
	return nil, fmt.Errorf("line %d: unsupported YAML tag %s", n.Line, tag)
}

// yaml11Bool returns the canonical form of a YAML 1.1 boolean.
func yaml11Bool(s string) (string, bool) {
	switch s {
	case "y", "Y", "yes", "Yes", "YES", "on", "On", "ON", "true", "True", "TRUE":
		return "true", true
	case "n", "N", "no", "No", "NO", "off", "Off", "OFF", "false", "False", "FALSE":
		return "false", true
	}
	return "", false
}
