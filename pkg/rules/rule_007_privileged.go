package rules

import "fmt"

// Rule007Privileged is separate from RULE-003 because the two differ in impact:
// privileged mode is a direct host escape and must fail the default CI gate by itself.
type Rule007Privileged struct{}

func init() {
	Register(&Rule007Privileged{})
}

func (r *Rule007Privileged) ID() string {
	return "RULE-007"
}

func (r *Rule007Privileged) Name() string {
	return "Privileged Container"
}

func (r *Rule007Privileged) Severity() Severity {
	return SeverityCritical
}

func (r *Rule007Privileged) Description() string {
	return "Privileged mode grants all capabilities and host device access, and disables seccomp and AppArmor confinement."
}

func (r *Rule007Privileged) Mitigation() string {
	return "Remove 'privileged: true'. Grant only the specific capabilities or devices the service needs."
}

func (r *Rule007Privileged) AttackVector() string {
	return "A process in a privileged container can mount the host's disk from /dev and write to it, for example adding a cron job or SSH key, which gives root on the host."
}

func (r *Rule007Privileged) Targets() []TargetType {
	return []TargetType{TargetCompose}
}

func (r *Rule007Privileged) Evaluate(ctx *ScanContext) ([]Finding, error) {
	if ctx.Compose == nil {
		return nil, nil
	}

	var findings []Finding
	for _, svc := range ctx.Compose.Services {
		if !svc.Privileged {
			continue
		}
		findings = append(findings, Finding{
			RuleID:       r.ID(),
			RuleName:     r.Name(),
			Severity:     r.Severity(),
			TargetFile:   ctx.FilePath,
			Line:         svc.PrivilegedLine,
			Message:      fmt.Sprintf("Service %q enables privileged mode ('privileged: %s')", svc.Name, svc.PrivilegedValue),
			Mitigation:   r.Mitigation(),
			AttackVector: r.AttackVector(),
		})
	}
	return findings, nil
}
