package compose

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/0DayMonxrch/warden/pkg/parser/yamltree"
)

// Parse reads Docker Compose content from an io.Reader, parses the YAML AST,
// and constructs a structured ParsedCompose representation.
func Parse(r io.Reader) (*ParsedCompose, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read compose content: %w", err)
	}
	return ParseBytes(data)
}

// ParseBytes parses every YAML document in data. Input that is not a Compose file is
// an error: returning an empty result would be reported as a clean scan.
func ParseBytes(data []byte) (*ParsedCompose, error) {
	parsed := &ParsedCompose{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	res := &yamltree.Resolver{}
	hasServices := false

	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to parse YAML syntax: %w", err)
		}
		if len(doc.Content) == 0 || doc.Content[0].Tag == "!!null" {
			continue
		}

		root, err := res.Resolve(doc.Content[0])
		if err != nil {
			return nil, fmt.Errorf("failed to resolve YAML: %w", err)
		}
		if root.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("line %d: expected a top-level mapping", root.Line)
		}

		for i := 0; i < len(root.Content); i += 2 {
			key, val := root.Content[i], root.Content[i+1]
			switch key.Value {
			case "version":
				parsed.Version = val.Value
			case "services":
				services, err := parseServices(val)
				if err != nil {
					return nil, err
				}
				hasServices = true
				// Documents are evaluated separately, not merged by service name.
				parsed.Services = append(parsed.Services, services...)
			}
		}
	}

	if !hasServices {
		return nil, errors.New("no top-level 'services' mapping: not a Compose file")
	}
	return parsed, nil
}

// ParseFile reads and parses a Docker Compose file from the given path.
func ParseFile(path string) (*ParsedCompose, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read compose file: %w", err)
	}
	parsed, err := ParseBytes(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	parsed.FilePath = path
	return parsed, nil
}

func parseServices(node *yaml.Node) ([]ServiceConfig, error) {
	if node.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: 'services' must be a mapping", node.Line)
	}

	services := make([]ServiceConfig, 0, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		key, val := node.Content[i], node.Content[i+1]
		if val.Kind != yaml.MappingNode && val.Tag != "!!null" {
			return nil, fmt.Errorf("line %d: service %q must be a mapping", key.Line, key.Value)
		}

		svc := ServiceConfig{Name: key.Value, Line: key.Line}
		parseServiceFields(&svc, val)
		services = append(services, svc)
	}
	return services, nil
}

// isTrue and isFalse accept the boolean spellings Compose casts from strings.
// A value matching neither (such as an unresolved ${VAR}) is unknown, and callers
// must pick the insecure reading.
func isTrue(s string) bool {
	switch strings.ToLower(s) {
	case "true", "yes", "y", "on", "1", "t":
		return true
	}
	return false
}

func isFalse(s string) bool {
	switch strings.ToLower(s) {
	case "false", "no", "n", "off", "0", "f", "", "null", "~":
		return true
	}
	return false
}

func parseServiceFields(svc *ServiceConfig, node *yaml.Node) {
	for i := 0; i < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		valNode := node.Content[i+1]

		switch keyNode.Value {
		case "image":
			svc.Image = valNode.Value

		case "user":
			svc.User = valNode.Value
			svc.UserLine = keyNode.Line
			svc.HasUser = true

		case "privileged":
			svc.Privileged = !isFalse(valNode.Value)
			svc.PrivilegedValue = valNode.Value
			svc.PrivilegedLine = keyNode.Line

		case "cap_add":
			svc.CapAdd = parseStringSlice(valNode)
			svc.CapAddLine = keyNode.Line

		case "cap_drop":
			svc.CapDrop = parseStringSlice(valNode)
			svc.CapDropLine = keyNode.Line

		case "security_opt":
			svc.SecurityOpt = parseStringSlice(valNode)
			svc.SecurityOptLine = keyNode.Line

		case "read_only":
			ro := isTrue(valNode.Value)
			svc.ReadOnly = &ro
			svc.ReadOnlyLine = keyNode.Line

		case "volumes":
			svc.Volumes = parseVolumes(valNode)

		case "mem_limit":
			svc.MemLimit = valNode.Value

		case "cpus":
			svc.CPUs = valNode.Value

		case "deploy":
			svc.Deploy = parseDeploy(valNode)
		}
	}
}

func parseStringSlice(node *yaml.Node) []string {
	var out []string
	if node.Kind == yaml.SequenceNode {
		for _, child := range node.Content {
			out = append(out, child.Value)
		}
	} else if node.Kind == yaml.ScalarNode && node.Value != "" {
		out = append(out, node.Value)
	}
	return out
}

func parseVolumes(node *yaml.Node) []VolumeMount {
	var mounts []VolumeMount
	if node.Kind != yaml.SequenceNode {
		return mounts
	}

	for _, item := range node.Content {
		if item.Kind == yaml.ScalarNode {
			// Short syntax: "source:target:ro" or "target"
			parts := strings.Split(item.Value, ":")
			m := VolumeMount{
				Raw:  item.Value,
				Line: item.Line,
			}
			if len(parts) >= 2 {
				m.Source = parts[0]
				m.Target = parts[1]
				if len(parts) >= 3 && slices.Contains(strings.Split(parts[2], ","), "ro") {
					m.ReadOnly = true
				}
			} else if len(parts) == 1 {
				m.Target = parts[0]
			}
			mounts = append(mounts, m)
		} else if item.Kind == yaml.MappingNode {
			// Long syntax: type: bind, source: ..., target: ..., read_only: true
			m := VolumeMount{
				Line: item.Line,
			}
			for i := 0; i < len(item.Content); i += 2 {
				k := item.Content[i].Value
				v := item.Content[i+1].Value
				switch k {
				case "source":
					m.Source = v
				case "target":
					m.Target = v
				case "read_only":
					m.ReadOnly = isTrue(v)
				}
			}
			m.Raw = fmt.Sprintf("%s:%s", m.Source, m.Target)
			mounts = append(mounts, m)
		}
	}

	return mounts
}

func parseDeploy(node *yaml.Node) *DeployConfig {
	if node.Kind != yaml.MappingNode {
		return nil
	}

	deploy := &DeployConfig{}
	for i := 0; i < len(node.Content); i += 2 {
		k := node.Content[i].Value
		v := node.Content[i+1]
		if k == "resources" && v.Kind == yaml.MappingNode {
			deploy.Resources = parseResources(v)
		}
	}
	return deploy
}

func parseResources(node *yaml.Node) *ResourceConfig {
	rc := &ResourceConfig{}
	for i := 0; i < len(node.Content); i += 2 {
		k := node.Content[i].Value
		v := node.Content[i+1]
		if k == "limits" && v.Kind == yaml.MappingNode {
			rc.Limits = parseResourceLimits(v, node.Content[i].Line)
		}
	}
	return rc
}

func parseResourceLimits(node *yaml.Node, line int) *ResourceLimits {
	limits := &ResourceLimits{Line: line}
	for i := 0; i < len(node.Content); i += 2 {
		k := node.Content[i].Value
		v := node.Content[i+1].Value
		switch k {
		case "cpus":
			limits.CPUs = v
		case "memory":
			limits.Memory = v
		case "pids":
			if p, err := strconv.ParseInt(v, 10, 64); err == nil {
				limits.Pids = p
			}
		}
	}
	return limits
}
