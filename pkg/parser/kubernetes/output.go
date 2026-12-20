package kubernetes

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ToJSON lists the parsed objects. Their content is left out because it can hold secrets.
func ToJSON(objs []Object) (string, error) {
	data, err := json.MarshalIndent(map[string]any{"objects": objs}, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal Kubernetes objects to JSON: %w", err)
	}
	return string(data), nil
}

// ToHumanReadable lists the parsed objects, one per line.
func ToHumanReadable(objs []Object) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Total Objects: %d\n", len(objs))
	for _, o := range objs {
		fmt.Fprintf(&sb, "  - %q %q", o.Kind, o.Name) // quoted so a name cannot forge a line
		if o.Namespace != "" {
			fmt.Fprintf(&sb, " in namespace %q", o.Namespace)
		}
		fmt.Fprintf(&sb, " (%q, Line %d)\n", o.File, o.Line)
	}
	return sb.String()
}
