// Package yamltree expands YAML syntax trees for the parsers that need line numbers.
package yamltree

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// Limits on the expanded tree. yaml.v3 does not expand aliases when decoding into
// a yaml.Node, so its own alias-bomb protection does not apply here.
const (
	maxDepth = 100
	maxNodes = 200_000
)

// Resolver expands aliases and "<<" merge keys so later code sees the same values
// Docker Compose or kubectl would. Expanded nodes keep their original line, so a finding points
// at the line that sets the value rather than at the alias.
type Resolver struct {
	nodes int // shared across documents: the budget is per file
}

// Resolve returns an expanded copy of n. Scalar nodes may be shared within the result.
func (r *Resolver) Resolve(n *yaml.Node) (*yaml.Node, error) {
	return r.resolve(n, 0)
}

func (r *Resolver) resolve(n *yaml.Node, depth int) (*yaml.Node, error) {
	// The depth limit also terminates self-referencing aliases.
	if depth > maxDepth {
		return nil, fmt.Errorf("line %d: nesting exceeds %d levels", n.Line, maxDepth)
	}
	if r.nodes++; r.nodes > maxNodes {
		return nil, fmt.Errorf("line %d: document expands to more than %d nodes", n.Line, maxNodes)
	}

	switch n.Kind {
	case yaml.AliasNode:
		return r.resolve(n.Alias, depth+1)
	case yaml.MappingNode:
		return r.resolveMapping(n, depth)
	case yaml.SequenceNode:
		out := *n
		out.Content = make([]*yaml.Node, 0, len(n.Content))
		for _, child := range n.Content {
			c, err := r.resolve(child, depth+1)
			if err != nil {
				return nil, err
			}
			out.Content = append(out.Content, c)
		}
		return &out, nil
	default:
		return n, nil
	}
}

func (r *Resolver) resolveMapping(n *yaml.Node, depth int) (*yaml.Node, error) {
	out := *n
	out.Content = make([]*yaml.Node, 0, len(n.Content))
	seen := make(map[string]bool, len(n.Content)/2)
	var merges []*yaml.Node

	for i := 0; i+1 < len(n.Content); i += 2 {
		key, err := r.resolve(n.Content[i], depth+1)
		if err != nil {
			return nil, err
		}
		if key.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("line %d: mapping key is not a scalar", n.Content[i].Line)
		}
		val, err := r.resolve(n.Content[i+1], depth+1)
		if err != nil {
			return nil, err
		}

		if key.Tag == "!!merge" {
			merges = append(merges, val)
			continue
		}
		// Picking one would let the other hide from the scan.
		if seen[key.Value] {
			return nil, fmt.Errorf("line %d: duplicate key %q", key.Line, key.Value)
		}
		seen[key.Value] = true
		out.Content = append(out.Content, key, val)
	}

	// Explicit keys win over merged ones; earlier merge sources win over later ones.
	for _, merge := range merges {
		sources := []*yaml.Node{merge}
		if merge.Kind == yaml.SequenceNode {
			sources = merge.Content
		}
		for _, src := range sources {
			if src.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("line %d: merge value is not a mapping", src.Line)
			}
			for i := 0; i+1 < len(src.Content); i += 2 {
				if key := src.Content[i]; !seen[key.Value] {
					seen[key.Value] = true
					out.Content = append(out.Content, key, src.Content[i+1])
				}
			}
		}
	}
	return &out, nil
}
