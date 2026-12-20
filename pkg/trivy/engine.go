// Package trivy runs Dockerfile and Kubernetes rules published by aquasecurity/trivy-checks.
//
// The rules are written in Rego, so they are evaluated with Open Policy Agent. This
// package supplies the input document and helper functions the rules expect from Trivy.
package trivy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown"

	"github.com/0DayMonxrch/warden/pkg/rules"
)

const (
	dockerfilePackage = "data.builtin.dockerfile."
	kubernetesPackage = "data.builtin.kubernetes."
	evalTimeout       = 30 * time.Second
)

// superseded lists imported rules skipped in favour of a stricter native rule.
// DS-0002 accepts a USER set in any stage, so it misses a final stage that runs as root.
// RULE-002 follows the final stage only.
var superseded = map[string]bool{"DS-0002": true}

// Source identifies the rules in use, so a report can be reproduced.
type Source struct {
	Version  string `json:"version"`
	Digest   string `json:"digest"`   // sha256 of the bundle archive
	Manifest string `json:"manifest"` // sha256 of the registry manifest; pins an update
}

func (s Source) String() string {
	return fmt.Sprintf("trivy-checks %s (%s)", s.Version, s.Digest)
}

type compiledRule struct {
	id         string
	target     rules.TargetType
	title      string
	severity   rules.Severity
	mitigation string
	query      rego.PreparedEvalQuery
}

// Engine evaluates a compiled set of rules. It is safe for concurrent use.
type Engine struct {
	source Source
	rules  []compiledRule
}

// Source returns the identity of the loaded rules.
func (e *Engine) Source() Source { return e.source }

func newEngine(bundle []byte, source Source) (*Engine, error) {
	modules, err := readBundle(bundle)
	if err != nil {
		return nil, fmt.Errorf("read rule bundle: %w", err)
	}

	e := &Engine{source: source}
	parsed := make(map[string]*ast.Module, len(modules))
	byPackage := make(map[string]compiledRule)
	ids := make(map[string]bool)
	perTarget := make(map[rules.TargetType]int)
	for name, src := range modules {
		module, err := ast.ParseModuleWithOpts(name, src, ast.ParserOptions{ProcessAnnotation: true})
		if err != nil {
			return nil, fmt.Errorf("parse rule %s: %w", name, err)
		}
		if module == nil {
			return nil, fmt.Errorf("rule %s is empty", name)
		}
		pkg := module.Package.Path.String()
		target := rules.TargetDockerfile
		if strings.HasPrefix(pkg, kubernetesPackage) {
			target = rules.TargetKubernetes
		}
		if target == rules.TargetKubernetes || strings.HasPrefix(pkg, dockerfilePackage) {
			rule, deprecated, err := readMetadata(module)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", name, err)
			}
			if target == rules.TargetKubernetes && !kubernetesRules[rule.id] {
				continue
			}
			if target == rules.TargetDockerfile && (deprecated || superseded[rule.id]) {
				continue
			}
			rule.target = target
			perTarget[target]++
			if ids[rule.id] {
				return nil, fmt.Errorf("rule %s: duplicate ID %s", name, rule.id)
			}
			ids[rule.id] = true
			byPackage[pkg] = rule
		}
		parsed[name] = module
	}
	if perTarget[rules.TargetDockerfile] == 0 {
		return nil, errors.New("bundle contains no Dockerfile rules")
	}
	// A rule that disappears upstream must not quietly stop running.
	for _, id := range slices.Sorted(maps.Keys(kubernetesRules)) {
		if !ids[id] {
			return nil, fmt.Errorf("bundle lacks Kubernetes rule %s", id)
		}
	}

	compiler := ast.NewCompiler().WithCapabilities(offlineCapabilities())
	if compiler.Compile(parsed); compiler.Failed() {
		return nil, fmt.Errorf("compile rules: %w", compiler.Errors)
	}
	for pkg, rule := range byPackage {
		rule.query, err = rego.New(
			rego.Query(pkg+".deny[result]"),
			rego.Compiler(compiler),
			resultNew,
			parseCommands,
		).PrepareForEval(context.Background())
		if err != nil {
			return nil, fmt.Errorf("prepare rule %s: %w", rule.id, err)
		}
		e.rules = append(e.rules, rule)
	}
	return e, nil
}

// offlineCapabilities removes every built-in whose result depends on anything but its
// arguments: network access, environment, clock and randomness. Rules that use one fail
// to compile, so a compromised bundle cannot send scanned content anywhere. The helper
// functions Trivy provides are added.
func offlineCapabilities() *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion()
	kept := make([]*ast.Builtin, 0, len(caps.Builtins))
	for _, b := range caps.Builtins {
		if !b.Nondeterministic {
			kept = append(kept, b)
		}
	}
	caps.Builtins = append(kept, trivyBuiltins...)
	caps.AllowNet = []string{}
	return caps
}

func readMetadata(module *ast.Module) (rule compiledRule, deprecated bool, err error) {
	for _, a := range module.Annotations {
		if a.Scope != "package" {
			continue
		}
		str := func(key string) string { s, _ := a.Custom[key].(string); return s }
		rule = compiledRule{
			id:         str("id"),
			title:      a.Title,
			severity:   rules.Severity(strings.ToUpper(str("severity"))),
			mitigation: str("recommended_action"),
		}
		if rule.mitigation == "" {
			rule.mitigation = str("recommended_actions") // spelling used by some rules
		}
		deprecated, _ = a.Custom["deprecated"].(bool)
		// An unknown severity compares below every threshold and would never fail the gate.
		if rule.id == "" || rule.severity.Level() == 0 {
			return rule, false, fmt.Errorf("invalid metadata: id %q, severity %q", rule.id, rule.severity)
		}
		return rule, deprecated, nil
	}
	return rule, false, errors.New("no package metadata")
}

// Evaluate implements rules.Provider. Trivy publishes no Compose rules, so other
// targets produce no findings here and rely on the native rules.
func (e *Engine) Evaluate(ctx context.Context, sc *rules.ScanContext) ([]rules.Finding, error) {
	ctx, cancel := context.WithTimeout(ctx, evalTimeout)
	defer cancel()

	switch sc.TargetType {
	case rules.TargetDockerfile:
		if sc.Dockerfile == nil {
			return nil, errors.New("no parsed Dockerfile in scan context")
		}
		return e.evaluate(ctx, sc.TargetType, dockerfileInput(sc.Dockerfile), sc.FilePath)
	case rules.TargetKubernetes:
		var findings []rules.Finding
		for _, obj := range sc.Kubernetes {
			input, err := kubernetesInput(obj)
			if err != nil {
				return nil, fmt.Errorf("build rule input: %w", err)
			}
			found, err := e.evaluate(ctx, sc.TargetType, input, obj.File)
			if err != nil {
				return nil, err
			}
			findings = append(findings, found...)
		}
		return findings, nil
	}
	return nil, nil
}

// evaluate runs the rules for target on one input document.
func (e *Engine) evaluate(ctx context.Context, target rules.TargetType, doc map[string]any, file string) ([]rules.Finding, error) {
	input, err := ast.InterfaceToValue(doc)
	if err != nil {
		return nil, fmt.Errorf("build rule input: %w", err)
	}
	var findings []rules.Finding
	for _, rule := range e.rules {
		if rule.target != target {
			continue
		}
		found, err := rule.evaluate(ctx, input, file)
		if err != nil {
			return nil, fmt.Errorf("evaluate rule %s: %w", rule.id, err)
		}
		findings = append(findings, found...)
	}
	return findings, nil
}

func (r compiledRule) evaluate(ctx context.Context, input ast.Value, file string) ([]rules.Finding, error) {
	finding := rules.Finding{
		RuleID:     r.id,
		RuleName:   r.title,
		Severity:   r.severity,
		TargetFile: file,
		Mitigation: r.mitigation,
	}

	// Failed built-in calls are left undefined, as in Trivy: rules rely on it to skip
	// values such as "EXPOSE ${PORT}".
	results, err := r.query.Eval(ctx, rego.EvalParsedInput(input))
	var evalErr *topdown.Error
	if errors.As(err, &evalErr) && evalErr.Code == topdown.ConflictErr {
		// A bug in the rule, triggered by this file: DS-0001 fails on a repeated global ARG.
		// Report it at the rule's severity, so the gate treats "unknown" like a hit and the
		// other rules still run.
		finding.Message = "Rule could not be evaluated on this file, so it may be violated: " + evalErr.Message
		return []rules.Finding{finding}, nil
	}
	if err != nil {
		return nil, err
	}

	findings := make([]rules.Finding, 0, len(results))
	for _, res := range results {
		hit, ok := res.Bindings["result"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("unexpected result %v", res.Bindings["result"])
		}
		f := finding
		f.Message, _ = hit["msg"].(string)
		f.Line = lineNumber(hit["startline"])
		f.EndLine = lineNumber(hit["endline"])
		findings = append(findings, f)
	}
	return findings, nil
}
