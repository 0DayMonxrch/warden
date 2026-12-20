package rules

import (
	"cmp"
	"fmt"

	"github.com/0DayMonxrch/warden/pkg/parser/kubernetes"
)

// Rule008RBACPath links workload -> ServiceAccount -> binding -> role. Each object can look
// harmless alone; only together do they show what a compromised workload can do.
type Rule008RBACPath struct{}

func init() {
	Register(&Rule008RBACPath{})
}

func (r *Rule008RBACPath) ID() string {
	return "RULE-008"
}

func (r *Rule008RBACPath) Name() string {
	return "Workload Can Take Over the Cluster Through RBAC"
}

func (r *Rule008RBACPath) Severity() Severity {
	return SeverityCritical
}

func (r *Rule008RBACPath) Description() string {
	return "The workload's ServiceAccount is bound to a role that can read secrets, create pods or change permissions."
}

func (r *Rule008RBACPath) Mitigation() string {
	return "Give the workload its own ServiceAccount with a minimal role. Set 'automountServiceAccountToken: false' if it does not call the Kubernetes API."
}

func (r *Rule008RBACPath) AttackVector() string {
	return "An attacker who compromises the application reads the ServiceAccount token mounted in the pod and calls the Kubernetes API with it, for example to read other credentials or start a privileged pod."
}

func (r *Rule008RBACPath) Targets() []TargetType {
	return []TargetType{TargetKubernetes}
}

// podSpec holds the fields that decide which token a pod gets.
type podSpec struct {
	ServiceAccountName string `yaml:"serviceAccountName"`
	ServiceAccount     string `yaml:"serviceAccount"` // deprecated name, still honoured
	Automount          *bool  `yaml:"automountServiceAccountToken"`
	Volumes            []struct {
		Projected struct {
			Sources []struct {
				Token *struct{ Audience string } `yaml:"serviceAccountToken"`
			}
		}
	}
}

// workloadKinds maps "group/kind" to the path of the pod spec.
var workloadKinds = map[string][]string{
	"/Pod":                   {"spec"},
	"/ReplicationController": {"spec", "template", "spec"},
	"apps/Deployment":        {"spec", "template", "spec"},
	"apps/ReplicaSet":        {"spec", "template", "spec"},
	"apps/StatefulSet":       {"spec", "template", "spec"},
	"apps/DaemonSet":         {"spec", "template", "spec"},
	"batch/Job":              {"spec", "template", "spec"},
	"batch/CronJob":          {"spec", "jobTemplate", "spec", "template", "spec"},
}

// account merges all copies of a ServiceAccount in the scanned files.
type account struct {
	loc       Location
	automount bool // at least one copy mounts the token
}

func (r *Rule008RBACPath) Evaluate(ctx *ScanContext) ([]Finding, error) {
	idx, err := newRBACIndex(ctx.Kubernetes)
	if err != nil {
		return nil, err
	}
	accounts, err := serviceAccounts(ctx.Kubernetes)
	if err != nil {
		return nil, err
	}

	var findings []Finding
	for _, obj := range ctx.Kubernetes {
		path, ok := workloadKinds[obj.Group()+"/"+obj.Kind]
		if !ok {
			continue
		}
		var spec podSpec
		if n := obj.Lookup(path...); n != nil {
			if err := decode(obj, n, &spec); err != nil {
				return nil, err
			}
		}

		key := objectKey{"ServiceAccount", namespaceOf(obj), cmp.Or(spec.ServiceAccountName, spec.ServiceAccount, "default")}
		paths := idx.paths[key]
		acct, inFiles := accounts[key]
		if len(paths) == 0 || !spec.hasToken(!inFiles || acct.automount) {
			continue
		}

		// One finding per workload keeps the report linear in the size of the input.
		first := paths[0]
		msg := fmt.Sprintf("%s %q runs as ServiceAccount %q, which can %s %s", obj.Kind, obj.Name, key.name, first.role.power, first.scope)
		if more := len(paths) - 1; more > 0 {
			msg += fmt.Sprintf(" (dangerous bindings not shown: %d)", more)
		}
		var related []Location
		for _, loc := range []Location{acct.loc, first.binding, first.role.source} {
			if loc.File != "" { // built-in roles and implicit accounts have no source
				related = append(related, loc)
			}
		}
		findings = append(findings, Finding{
			RuleID:       r.ID(),
			RuleName:     r.Name(),
			Severity:     r.Severity(),
			TargetFile:   obj.File,
			Line:         obj.Line,
			Message:      msg,
			Mitigation:   r.Mitigation(),
			AttackVector: r.AttackVector(),
			Related:      related,
		})
	}
	return findings, nil
}

// hasToken reports whether the pod holds a token the API server accepts.
func (s podSpec) hasToken(accountDefault bool) bool {
	for _, v := range s.Volumes {
		for _, src := range v.Projected.Sources {
			if src.Token != nil && src.Token.Audience == "" { // mounted by hand
				return true
			}
		}
	}
	if s.Automount != nil { // the pod's setting overrides the account's
		return *s.Automount
	}
	return accountDefault
}

func serviceAccounts(objs []kubernetes.Object) (map[objectKey]account, error) {
	accounts := map[objectKey]account{}
	for _, obj := range objs {
		if obj.Group() != "" || obj.Kind != "ServiceAccount" {
			continue
		}
		var sa struct {
			Automount *bool `yaml:"automountServiceAccountToken"`
		}
		if err := decode(obj, obj.Node, &sa); err != nil {
			return nil, err
		}
		key := objectKey{"ServiceAccount", namespaceOf(obj), obj.Name}
		mounts := sa.Automount == nil || *sa.Automount
		if old, ok := accounts[key]; !ok || mounts && !old.automount {
			accounts[key] = account{
				loc:       Location{File: obj.File, Line: obj.Line, Message: fmt.Sprintf("ServiceAccount %q", obj.Name)},
				automount: mounts,
			}
		}
	}
	return accounts, nil
}
