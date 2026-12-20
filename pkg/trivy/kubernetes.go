package trivy

import (
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/0DayMonxrch/warden/pkg/parser/kubernetes"
)

// kubernetesRules are the imported Kubernetes rules Warden runs. The list is fixed because
// many others need live cluster data and would never report anything on a manifest.
var kubernetesRules = map[string]bool{
	"KSV-0001": true, // privilege escalation allowed
	"KSV-0005": true, // SYS_ADMIN capability
	"KSV-0006": true, // docker.sock mounted
	"KSV-0008": true, // host IPC
	"KSV-0009": true, // host network
	"KSV-0010": true, // host PID
	"KSV-0012": true, // may run as root
	"KSV-0014": true, // writable root filesystem
	"KSV-0017": true, // privileged
	"KSV-0022": true, // any added capability, such as ALL
	"KSV-0023": true, // hostPath volume
	"KSV-0041": true, // ClusterRole can manage secrets
	"KSV-0044": true, // wildcard role
}

// lineKey holds the source lines of a mapping. Rules pass the mapping that caused a finding
// to result.new, which reads the lines from here. The name is Trivy's. The parser rejects
// manifests that contain it, so a file cannot forge its own line numbers.
const lineKey = "__defsec_metadata"

// kubernetesInput builds the document the rules query: the object, plus lines, minus three
// things that would stop a rule from reporting.
func kubernetesInput(obj kubernetes.Object) (map[string]any, error) {
	v, _, err := inputValue(obj.Node)
	if err != nil {
		return nil, err
	}
	input, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("line %d: object is not a mapping", obj.Line)
	}

	// The rule library takes a "review" key for an admission request and would check the
	// object inside it instead of this one.
	delete(input, "review")

	// Rules put metadata.name in their message and report nothing when it is missing, as it
	// is in a manifest that uses generateName.
	meta, ok := input["metadata"].(map[string]any)
	if !ok {
		meta = map[string]any{}
		input["metadata"] = meta
	}
	if name, _ := meta["name"].(string); name == "" {
		meta["name"] = "(unnamed)"
		if prefix, _ := meta["generateName"].(string); prefix != "" {
			meta["name"] = prefix + "*"
		}
	}
	return input, nil
}

// inputValue converts n and returns the last line it covers.
func inputValue(n *yaml.Node) (value any, end int, err error) {
	end = n.Line
	switch n.Kind {
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2+1)
		for i := 0; i+1 < len(n.Content); i += 2 {
			v, last, err := inputValue(n.Content[i+1])
			if err != nil {
				return nil, 0, err
			}
			end = max(end, n.Content[i].Line, last)
			// Kubernetes treats null as not set. The rule library fails on a null
			// securityContext and skips the whole container.
			if v != nil {
				out[n.Content[i].Value] = v
			}
		}
		out[lineKey] = map[string]any{"startline": n.Line, "endline": end}
		return out, end, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, item := range n.Content {
			v, last, err := inputValue(item)
			if err != nil {
				return nil, 0, err
			}
			end = max(end, last)
			out = append(out, v)
		}
		return out, end, nil
	default:
		err = n.Decode(&value)
		return value, end, err
	}
}
