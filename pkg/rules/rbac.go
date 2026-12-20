package rules

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/0DayMonxrch/warden/pkg/parser/kubernetes"
)

const rbacGroup = "rbac.authorization.k8s.io"

// builtinRoles exist in every cluster, so manifests refer to them without defining them.
// Only those that allow a takeover are listed.
var builtinRoles = map[string]string{
	"cluster-admin": "do anything",
	"admin":         "read secrets and create pods",
	"edit":          "read secrets and create pods",
}

// objectKey identifies an object. Namespace is empty for cluster-wide kinds.
type objectKey struct{ kind, namespace, name string }

// roleInfo is what Warden knows about a role. power is empty if the role is harmless.
type roleInfo struct {
	power      string
	source     Location // the rule that grants power
	aggregated bool     // the cluster fills in the rules from other roles
}

// rbacPath is one dangerous binding of a ServiceAccount.
type rbacPath struct {
	binding Location
	role    roleInfo
	scope   string
}

// rbacIndex links ServiceAccounts to the dangerous roles bound to them.
type rbacIndex struct {
	roles      map[objectKey]roleInfo
	paths      map[objectKey][]rbacPath // by ServiceAccount
	unresolved []Location
}

type policyRule struct {
	APIGroups     []string `yaml:"apiGroups"`
	Resources     []string `yaml:"resources"`
	ResourceNames []string `yaml:"resourceNames"`
	Verbs         []string `yaml:"verbs"`
}

// UnresolvedRoles lists bindings whose role is not in objs, or is assembled by the cluster.
// They could hide an attack path.
func UnresolvedRoles(objs []kubernetes.Object) ([]Location, error) {
	idx, err := newRBACIndex(objs)
	if err != nil {
		return nil, err
	}
	return idx.unresolved, nil
}

func newRBACIndex(objs []kubernetes.Object) (*rbacIndex, error) {
	idx := &rbacIndex{roles: map[objectKey]roleInfo{}, paths: map[objectKey][]rbacPath{}}
	// Roles first: a binding may come before its role.
	for _, obj := range objs {
		if obj.Group() == rbacGroup && (obj.Kind == "Role" || obj.Kind == "ClusterRole") {
			if err := idx.addRole(obj); err != nil {
				return nil, err
			}
		}
	}
	for _, obj := range objs {
		if obj.Group() == rbacGroup && (obj.Kind == "RoleBinding" || obj.Kind == "ClusterRoleBinding") {
			if err := idx.addBinding(obj); err != nil {
				return nil, err
			}
		}
	}
	return idx, nil
}

func (idx *rbacIndex) addRole(obj kubernetes.Object) error {
	var role struct {
		AggregationRule *yaml.Node  `yaml:"aggregationRule"`
		Rules           []yaml.Node `yaml:"rules"`
	}
	if err := decode(obj, obj.Node, &role); err != nil {
		return err
	}
	key := roleKey(obj.Kind, namespaceOf(obj), obj.Name)
	// A folder can hold several copies of a role, for example per environment. The
	// dangerous one counts, whatever the order.
	info := idx.roles[key]
	info.aggregated = info.aggregated || role.AggregationRule != nil
	for i := range role.Rules {
		if info.power != "" {
			break
		}
		var rule policyRule
		if err := decode(obj, &role.Rules[i], &rule); err != nil {
			return err
		}
		info.power = rule.power()
		info.source = Location{
			File: obj.File, Line: role.Rules[i].Line,
			Message: fmt.Sprintf("%s %q can %s", obj.Kind, obj.Name, info.power),
		}
	}
	idx.roles[key] = info
	return nil
}

func (idx *rbacIndex) addBinding(obj kubernetes.Object) error {
	var binding struct {
		RoleRef  struct{ Kind, Name string } `yaml:"roleRef"`
		Subjects []struct{ Kind, Name, Namespace string }
	}
	if err := decode(obj, obj.Node, &binding); err != nil {
		return err
	}
	ref := binding.RoleRef
	loc := Location{
		File: obj.File, Line: obj.Line,
		Message: fmt.Sprintf("%s %q grants %s %q", obj.Kind, obj.Name, ref.Kind, ref.Name),
	}

	role, known := idx.roles[roleKey(ref.Kind, namespaceOf(obj), ref.Name)]
	if power := builtinRoles[ref.Name]; power != "" && ref.Kind == "ClusterRole" {
		role, known = roleInfo{power: power}, true
	}
	if role.power == "" {
		if !known {
			loc.Message += ", which is not in the scanned files"
			idx.unresolved = append(idx.unresolved, loc)
		} else if role.aggregated {
			loc.Message += ", whose rules the cluster collects from other roles"
			idx.unresolved = append(idx.unresolved, loc)
		}
		return nil
	}

	scope := "in the whole cluster"
	if obj.Kind == "RoleBinding" {
		scope = fmt.Sprintf("in namespace %q", namespaceOf(obj))
	}
	for _, s := range binding.Subjects {
		account := objectKey{"ServiceAccount", cmp.Or(s.Namespace, namespaceOf(obj)), s.Name}
		switch s.Kind {
		case "ServiceAccount":
		case "User": // a ServiceAccount is also a user with this name
			rest, ok := strings.CutPrefix(s.Name, "system:serviceaccount:")
			if !ok {
				continue
			}
			account.namespace, account.name, _ = strings.Cut(rest, ":")
		default:
			continue
		}
		idx.paths[account] = append(idx.paths[account], rbacPath{binding: loc, role: role, scope: scope})
	}
	return nil
}

// power says how the rule allows a takeover, or returns "" if it does not.
func (r policyRule) power() string {
	// A rule limited to named objects is least privilege, and never allows create. An empty
	// name is not a limit: it matches requests that carry no name, such as list.
	if len(r.ResourceNames) > 0 && !slices.Contains(r.ResourceNames, "") {
		return ""
	}
	switch {
	case r.allows("*", "*", "*"):
		return "do anything"
	case r.allows(rbacGroup, "*", "*"):
		return "change its own permissions"
	case r.allows("", "secrets", "get", "list", "watch"):
		return "read secrets"
	case r.allows("", "pods", "create"), r.allows("", "replicationcontrollers", "create"),
		r.allows("apps", "deployments", "create"), r.allows("apps", "daemonsets", "create"),
		r.allows("apps", "statefulsets", "create"), r.allows("apps", "replicasets", "create"),
		r.allows("batch", "jobs", "create"), r.allows("batch", "cronjobs", "create"):
		return "create pods"
	}
	return ""
}

// allows reports whether the rule covers group and resource with at least one of verbs.
func (r policyRule) allows(group, resource string, verbs ...string) bool {
	has := func(list []string, want string) bool {
		return slices.Contains(list, want) || slices.Contains(list, "*")
	}
	return has(r.APIGroups, group) && has(r.Resources, resource) &&
		slices.ContainsFunc(verbs, func(v string) bool { return has(r.Verbs, v) })
}

func roleKey(kind, namespace, name string) objectKey {
	if kind == "ClusterRole" {
		namespace = ""
	}
	return objectKey{kind, namespace, name}
}

func namespaceOf(obj kubernetes.Object) string {
	return cmp.Or(obj.Namespace, "default")
}

// decode fails on a value of the wrong type. Kubernetes rejects it too, and ignoring it
// could hide a path.
func decode(obj kubernetes.Object, n *yaml.Node, dst any) error {
	if err := n.Decode(dst); err != nil {
		return fmt.Errorf("%s: %s %q: %w", obj.File, obj.Kind, obj.Name, err)
	}
	return nil
}
