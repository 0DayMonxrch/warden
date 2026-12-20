package rules

import (
	"context"
	"fmt"
	"sort"
)

// Provider supplies findings from a rule source other than the native registry.
type Provider interface {
	Evaluate(ctx context.Context, sc *ScanContext) ([]Finding, error)
}

// Scan executes all registered rules applicable to the target in sc, then each provider.
// Any failure fails the scan, since partial findings could pass the CI gate.
// Returns a slice of findings sorted by severity (descending) then file, line and rule ID (ascending).
func Scan(ctx context.Context, sc *ScanContext, providers ...Provider) ([]Finding, error) {
	if sc == nil {
		return nil, fmt.Errorf("scan context is nil")
	}

	// Rules skip a nil model, so a missing one would otherwise look like a clean scan.
	switch {
	case sc.TargetType == TargetDockerfile && sc.Dockerfile == nil,
		sc.TargetType == TargetCompose && sc.Compose == nil,
		sc.TargetType == TargetKubernetes && len(sc.Kubernetes) == 0:
		return nil, fmt.Errorf("no parsed %s in scan context", sc.TargetType)
	}

	rules := GetRulesForTarget(sc.TargetType)
	if len(rules) == 0 && len(providers) == 0 {
		return nil, fmt.Errorf("no rules for target type %q", sc.TargetType)
	}
	var allFindings []Finding

	for _, rule := range rules {
		findings, err := rule.Evaluate(sc)
		if err != nil {
			return nil, fmt.Errorf("rule %s (%s) evaluation failed: %w", rule.ID(), rule.Name(), err)
		}
		allFindings = append(allFindings, findings...)
	}

	for _, p := range providers {
		findings, err := p.Evaluate(ctx, sc)
		if err != nil {
			return nil, err
		}
		allFindings = append(allFindings, findings...)
	}

	// Sort findings by severity level descending, then file, line and rule ID ascending
	sort.SliceStable(allFindings, func(i, j int) bool {
		lvlI := allFindings[i].Severity.Level()
		lvlJ := allFindings[j].Severity.Level()
		if lvlI != lvlJ {
			return lvlI > lvlJ
		}
		if allFindings[i].TargetFile != allFindings[j].TargetFile {
			return allFindings[i].TargetFile < allFindings[j].TargetFile
		}
		if allFindings[i].Line != allFindings[j].Line {
			return allFindings[i].Line < allFindings[j].Line
		}
		return allFindings[i].RuleID < allFindings[j].RuleID
	})

	return allFindings, nil
}
