package trivy

import (
	"encoding/json"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown/builtins"
	"github.com/open-policy-agent/opa/v1/types"
	"mvdan.cc/sh/v3/syntax"
)

// These are the two functions the imported rules expect Trivy to provide. A bundle that
// needs any other fails to compile, which makes the update fail rather than lose the rule.

var (
	resultNewType     = types.NewFunction(types.Args(types.S, types.A), types.A)
	parseCommandsType = types.NewFunction(types.Args(types.S), types.NewArray(nil, types.NewArray(nil, types.S)))

	// trivyBuiltins declares them to the compiler.
	trivyBuiltins = []*ast.Builtin{
		{Name: "result.new", Decl: resultNewType},
		{Name: "sh.parse_commands", Decl: parseCommandsType},
	}
)

// resultNew is result.new(msg, cause). It copies the source lines of the instruction or
// Kubernetes mapping that caused the finding.
var resultNew = rego.Function2(
	&rego.Function{Name: "result.new", Decl: resultNewType},
	func(_ rego.BuiltinContext, msg, cause *ast.Term) (*ast.Term, error) {
		start, end := "StartLine", "EndLine"
		if lines := cause.Get(ast.StringTerm(lineKey)); lines != nil {
			cause, start, end = lines, "startline", "endline"
		}
		field := func(name string) *ast.Term {
			if t := cause.Get(ast.StringTerm(name)); t != nil {
				return t
			}
			return ast.IntNumberTerm(0) // the finding concerns the whole file
		}
		return ast.ObjectTerm(
			[2]*ast.Term{ast.StringTerm("msg"), msg},
			[2]*ast.Term{ast.StringTerm("startline"), field(start)},
			[2]*ast.Term{ast.StringTerm("endline"), field(end)},
		), nil
	},
)

// parseCommands is sh.parse_commands(script). It returns each command in the script as a
// list of words.
var parseCommands = rego.Function1(
	&rego.Function{Name: "sh.parse_commands", Decl: parseCommandsType},
	func(_ rego.BuiltinContext, script *ast.Term) (*ast.Term, error) {
		s, err := builtins.StringOperand(script.Value, 1)
		if err != nil {
			return nil, err
		}
		file, err := syntax.NewParser().Parse(strings.NewReader(string(s)), "")
		if err != nil {
			return nil, err
		}

		printer := syntax.NewPrinter()
		var commands []*ast.Term
		var printErr error
		syntax.Walk(file, func(node syntax.Node) bool {
			call, ok := node.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			words := make([]*ast.Term, 0, len(call.Args))
			for _, arg := range call.Args {
				var sb strings.Builder
				if err := printer.Print(&sb, arg); err != nil {
					printErr = err
					return false
				}
				words = append(words, ast.StringTerm(sb.String()))
			}
			commands = append(commands, ast.ArrayTerm(words...))
			return true
		})
		if printErr != nil {
			return nil, printErr
		}
		return ast.ArrayTerm(commands...), nil
	},
)

func lineNumber(v any) int {
	n, ok := v.(json.Number)
	if !ok {
		return 0
	}
	i, err := n.Int64()
	if err != nil {
		return 0
	}
	return int(i)
}
