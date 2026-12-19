package trivy

import (
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/parser"

	"github.com/0DayMonxrch/warden/pkg/parser/dockerfile"
)

// dockerfileInput builds the document the rules query. Its shape is Trivy's, defined in
// pkg/iac/scanners/dockerfile/parser of aquasecurity/trivy. A difference from that shape
// makes a rule miss silently, so keep the two in step.
func dockerfileInput(d *dockerfile.ParsedDockerfile) map[string]any {
	var stages []any
	var commands []any
	name := "args" // holds instructions before the first FROM
	index := 0
	flush := func() {
		if len(commands) > 0 {
			stages = append(stages, map[string]any{"Name": name, "Commands": commands})
		}
		commands = nil
	}

	for _, inst := range d.Instructions {
		if inst.Name == "FROM" {
			flush()
			if name != "args" {
				index++
			}
			name = strings.TrimSpace(strings.TrimPrefix(inst.Original, "FROM "))
		}
		cmd := command(inst)
		cmd["Stage"] = index
		cmd["Path"] = d.FilePath
		commands = append(commands, cmd)
	}
	flush()
	return map[string]any{"Stages": stages}
}

func command(inst dockerfile.Instruction) map[string]any {
	node := inst.RawNode
	subCmd := ""
	if node.Next != nil && len(node.Next.Children) > 0 { // ONBUILD <instruction>
		node = node.Next.Children[0]
		subCmd = node.Value
	}

	original := inst.Original
	values := []any{}
	if len(node.Heredocs) > 0 && node.Next != nil {
		original = node.Original + "\n" + heredocs(node)
		values = append(values, heredocScript(node))
	} else {
		for n := node.Next; n != nil; n = n.Next {
			values = append(values, n.Value)
		}
	}

	flags := make([]any, 0, len(inst.Flags))
	for _, f := range inst.Flags {
		flags = append(flags, f)
	}
	return map[string]any{
		"Cmd":       strings.ToLower(inst.Name),
		"SubCmd":    subCmd,
		"Flags":     flags,
		"Value":     values,
		"Original":  original,
		"JSON":      node.Attributes["json"],
		"StartLine": inst.StartLine,
		"EndLine":   inst.EndLine,
	}
}

func heredocs(node *parser.Node) string {
	parts := make([]string, 0, len(node.Heredocs))
	for _, h := range node.Heredocs {
		parts = append(parts, h.Content+h.Name)
	}
	return strings.Join(parts, "\n")
}

// heredocScript returns what the shell would run. A plain "RUN <<EOF" body is joined into
// one line; anything more complex is passed through whole, as BuildKit does.
func heredocScript(node *parser.Node) string {
	first := node.Heredocs[0]
	if h, err := parser.ParseHeredoc(node.Next.Value); err != nil || h == nil || strings.HasPrefix(first.Content, "#!") {
		return node.Next.Value + "\n" + heredocs(node)
	}
	content := first.Content
	if first.Chomp {
		content = parser.ChompHeredocContent(content)
	}
	content = strings.TrimSuffix(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	return strings.ReplaceAll(content, "\n", " ; ")
}
