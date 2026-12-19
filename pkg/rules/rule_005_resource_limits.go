package rules

import (
	"fmt"
	"strings"
)

type Rule005ResourceLimits struct{}

func init() {
	Register(&Rule005ResourceLimits{})
}

func (r *Rule005ResourceLimits) ID() string {
	return "RULE-005"
}

func (r *Rule005ResourceLimits) Name() string {
	return "Missing Resource Limits"
}

func (r *Rule005ResourceLimits) Severity() Severity {
	return SeverityHigh
}

func (r *Rule005ResourceLimits) Description() string {
	return "Lack of CPU or memory limits makes the host vulnerable to Denial of Service (DoS) attacks."
}

func (r *Rule005ResourceLimits) Mitigation() string {
	return "Define CPU and memory limits with 'cpus' and 'mem_limit', or under 'deploy.resources.limits'."
}

func (r *Rule005ResourceLimits) AttackVector() string {
	return "Without CPU and memory limits, an unconstrained or compromised container process can exhaust host memory and CPU, triggering the kernel OOM killer against host daemons or starving co-located containers."
}

func (r *Rule005ResourceLimits) Targets() []TargetType {
	return []TargetType{TargetCompose}
}

func (r *Rule005ResourceLimits) Evaluate(ctx *ScanContext) ([]Finding, error) {
	if ctx.Compose == nil {
		return nil, nil
	}

	var findings []Finding

	for _, svc := range ctx.Compose.Services {
		hasCPU := isLimited(svc.CPUs)
		hasMemory := isLimited(svc.MemLimit)

		if svc.Deploy != nil && svc.Deploy.Resources != nil && svc.Deploy.Resources.Limits != nil {
			if isLimited(svc.Deploy.Resources.Limits.CPUs) {
				hasCPU = true
			}
			if isLimited(svc.Deploy.Resources.Limits.Memory) {
				hasMemory = true
			}
		}

		if !hasCPU || !hasMemory {
			var missing []string
			if !hasCPU {
				missing = append(missing, "CPU")
			}
			if !hasMemory {
				missing = append(missing, "memory")
			}

			findings = append(findings, Finding{
				RuleID:       r.ID(),
				RuleName:     r.Name(),
				Severity:     r.Severity(),
				TargetFile:   ctx.FilePath,
				Line:         svc.Line,
				Message:      fmt.Sprintf("Service %q is missing resource limits (%s)", svc.Name, strings.Join(missing, ", ")),
				Mitigation:   r.Mitigation(),
				AttackVector: r.AttackVector(),
			})
		}
	}

	return findings, nil
}

// isLimited reports whether a limit is set and non-zero; Docker treats zero as unlimited.
func isLimited(v string) bool {
	number := strings.TrimRight(strings.ToLower(strings.TrimSpace(v)), "bkmgt")
	return strings.Trim(number, "0.") != ""
}
