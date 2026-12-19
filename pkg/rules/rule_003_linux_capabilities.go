package rules

import (
	"fmt"
	"strings"
)

type Rule003LinuxCapabilities struct{}

func init() {
	Register(&Rule003LinuxCapabilities{})
}

func (r *Rule003LinuxCapabilities) ID() string {
	return "RULE-003"
}

func (r *Rule003LinuxCapabilities) Name() string {
	return "Unnecessary Linux Capabilities"
}

func (r *Rule003LinuxCapabilities) Severity() Severity {
	return SeverityMedium
}

func (r *Rule003LinuxCapabilities) Description() string {
	return "Excessive Linux capabilities broaden the attack surface and can allow container escape."
}

func (r *Rule003LinuxCapabilities) Mitigation() string {
	return "Drop unneeded capabilities with 'cap_drop: [ALL]' and selectively add required ones with 'cap_add'."
}

func (r *Rule003LinuxCapabilities) AttackVector() string {
	return "Excessive capabilities (e.g. CAP_SYS_ADMIN, CAP_NET_RAW) provide direct access to kernel interfaces, device nodes, and raw sockets, bypassing container isolation and facilitating escape."
}

func (r *Rule003LinuxCapabilities) Targets() []TargetType {
	return []TargetType{TargetCompose}
}

func (r *Rule003LinuxCapabilities) Evaluate(ctx *ScanContext) ([]Finding, error) {
	if ctx.Compose == nil {
		return nil, nil
	}

	var findings []Finding

	for _, svc := range ctx.Compose.Services {
		// Check if ALL capabilities are dropped
		hasDropAll := false
		for _, cap := range svc.CapDrop {
			if strings.EqualFold(strings.TrimSpace(cap), "all") {
				hasDropAll = true
				break
			}
		}

		var line int
		var msg string
		if added := dangerousCaps(svc.CapAdd); !hasDropAll {
			line = svc.CapDropLine
			msg = fmt.Sprintf("Service %q does not drop all default Linux capabilities ('cap_drop: [ALL]')", svc.Name)
		} else if len(added) > 0 {
			line = svc.CapAddLine
			msg = fmt.Sprintf("Service %q adds capabilities that enable container escape or host tampering: %q", svc.Name, added)
		} else {
			continue
		}
		if line == 0 {
			line = svc.Line
		}
		findings = append(findings, Finding{
			RuleID:       r.ID(),
			RuleName:     r.Name(),
			Severity:     r.Severity(),
			TargetFile:   ctx.FilePath,
			Line:         line,
			Message:      msg,
			Mitigation:   r.Mitigation(),
			AttackVector: r.AttackVector(),
		})
	}

	return findings, nil
}

// dangerousCaps returns the entries of caps that undo the protection of cap_drop: [ALL].
func dangerousCaps(caps []string) []string {
	var out []string
	for _, c := range caps {
		switch strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_") {
		case "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF", "NET_ADMIN", "NET_RAW":
			out = append(out, c)
		}
	}
	return out
}
