package dockerfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/command"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
)

// ErrNotDockerfile reports text that BuildKit's parser reads but docker build would refuse.
var ErrNotDockerfile = errors.New("not a Dockerfile")

// Parse reads Dockerfile content from an io.Reader, parses it using BuildKit,
// and constructs a structured ParsedDockerfile representation.
func Parse(r io.Reader) (*ParsedDockerfile, error) {
	result, err := parser.Parse(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotDockerfile, err)
	}

	if err := checkInstructions(result.AST); err != nil {
		return nil, err
	}
	return fromBuildKitResult(result)
}

// checkInstructions rejects what BuildKit's parser accepts but docker build does not: the parser
// reads any line as an instruction, so plain text would scan as a Dockerfile and report findings
// for a file that cannot be built. Every instruction must be known, and the first one that is not
// ARG must be FROM. Rejected: BuildKit's instructions.Parse, which also refuses labs-only flags
// such as FROM --reset that RULE-002 must still read.
func checkInstructions(ast *parser.Node) error {
	if ast == nil {
		return ErrNotDockerfile
	}
	seenFrom := false
	for _, n := range ast.Children {
		name := strings.ToLower(n.Value)
		if _, ok := command.Commands[name]; !ok {
			return fmt.Errorf("%w: line %d starts with %q, which is not a Dockerfile instruction", ErrNotDockerfile, n.StartLine, truncate(n.Value, 40))
		}
		switch {
		case name == command.From:
			seenFrom = true
		case !seenFrom && name != command.Arg:
			return fmt.Errorf("%w: line %d has %s before the first FROM", ErrNotDockerfile, n.StartLine, strings.ToUpper(name))
		}
	}
	if !seenFrom {
		return fmt.Errorf("%w: no FROM instruction", ErrNotDockerfile)
	}
	return nil
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// ParseBytes parses Dockerfile content from raw bytes.
func ParseBytes(data []byte) (*ParsedDockerfile, error) {
	return Parse(bytes.NewReader(data))
}

// fromBuildKitResult maps the low-level BuildKit parse tree into Warden's ParsedDockerfile model.
func fromBuildKitResult(res *parser.Result) (*ParsedDockerfile, error) {
	if res == nil || res.AST == nil {
		return nil, fmt.Errorf("empty or invalid parse result")
	}

	parsed := &ParsedDockerfile{
		EscapeToken: string(res.EscapeToken),
		RawResult:   res,
	}

	for _, w := range res.Warnings {
		loc := ""
		if w.Location != nil {
			loc = fmt.Sprintf(" (line %d)", w.Location.Start.Line)
		}
		parsed.Warnings = append(parsed.Warnings, fmt.Sprintf("%s%s", w.Short, loc))
	}

	var currentStage *Stage
	stageIndex := -1

	for _, node := range res.AST.Children {
		inst := convertNode(node, max(stageIndex, 0))

		// Check if this instruction starts a new build stage (FROM)
		if inst.Name == "FROM" {
			stageIndex++
			inst.Stage = stageIndex

			baseImage, stageName := parseFromArgs(inst.Args)
			newStage := Stage{
				Index:        stageIndex,
				BaseImage:    baseImage,
				Name:         stageName,
				Instructions: []Instruction{inst},
			}
			parsed.Stages = append(parsed.Stages, newStage)
			currentStage = &parsed.Stages[len(parsed.Stages)-1]
		} else {
			if currentStage == nil {
				// Instructions prior to the first FROM (e.g. global ARG)
				globalStage := Stage{
					Index:        0,
					BaseImage:    "",
					Name:         "global",
					Instructions: []Instruction{inst},
				}
				parsed.Stages = append(parsed.Stages, globalStage)
				currentStage = &parsed.Stages[0]
				stageIndex = 0
			} else {
				currentStage.Instructions = append(currentStage.Instructions, inst)
			}
		}

		parsed.Instructions = append(parsed.Instructions, inst)
	}

	return parsed, nil
}

// convertNode converts a BuildKit parser.Node into a Warden Instruction.
func convertNode(node *parser.Node, stageIndex int) Instruction {
	inst := Instruction{
		Name:      strings.ToUpper(node.Value),
		Flags:     node.Flags,
		StartLine: node.StartLine,
		EndLine:   node.EndLine,
		Original:  strings.TrimSpace(node.Original),
		Stage:     stageIndex,
		RawNode:   node,
	}

	// In BuildKit's AST:
	// node.Next points to the first argument token.
	// Subsequent tokens in the s-expression are chained via curr.Next.
	for curr := node.Next; curr != nil; curr = curr.Next {
		inst.Args = append(inst.Args, curr.Value)
	}

	return inst
}

// parseFromArgs extracts the base image and optional alias ("AS <name>") from FROM arguments.
func parseFromArgs(args []string) (string, string) {
	if len(args) == 0 {
		return "", ""
	}

	baseImage := args[0]
	var stageName string

	for i := 1; i < len(args); i++ {
		if strings.EqualFold(args[i], "as") && i+1 < len(args) {
			stageName = args[i+1]
			break
		}
	}

	return baseImage, stageName
}
