package rules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/0DayMonxrch/warden/pkg/parser/kubernetes"
)

func parseManifests(t *testing.T, docs ...string) []kubernetes.Object {
	t.Helper()
	var objs []kubernetes.Object
	for i, doc := range docs {
		found, err := kubernetes.ParseBytes([]byte(doc), fmt.Sprintf("%d.yml", i))
		if err != nil {
			t.Fatal(err)
		}
		objs = append(objs, found...)
	}
	return objs
}

func rule008(t *testing.T, docs ...string) []Finding {
	t.Helper()
	findings, err := (&Rule008RBACPath{}).Evaluate(&ScanContext{Kubernetes: parseManifests(t, docs...)})
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

func pod(spec string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: app}\nspec: {" + spec + "}\n"
}

func binding(kind, meta, roleRef, subject string) string {
	return "apiVersion: rbac.authorization.k8s.io/v1\nkind: " + kind + "\nmetadata: {name: b" + meta + "}\nroleRef: {" + roleRef + "}\nsubjects: [{" + subject + "}]\n"
}

func role(kind, rule string) string {
	return "apiVersion: rbac.authorization.k8s.io/v1\nkind: " + kind + "\nmetadata: {name: r}\nrules: [{" + rule + "}]\n"
}

const (
	toDefault   = "kind: ServiceAccount, name: default, namespace: default"
	toR         = "kind: ClusterRole, name: r"
	readSecrets = `apiGroups: [""], resources: [secrets], verbs: [get]`
)

// Which permissions count as a takeover.
func TestRule008Permissions(t *testing.T) {
	for _, tt := range []struct {
		rule string
		want string // part of the message; empty if the rule must stay quiet
	}{
		{readSecrets, "read secrets"},
		{`apiGroups: [""], resources: [secrets], verbs: [watch]`, "read secrets"},
		{`apiGroups: ["*"], resources: ["*"], verbs: [list]`, "read secrets"},
		{`apiGroups: [""], resources: [pods], verbs: [create]`, "create pods"},
		{`apiGroups: [apps], resources: [daemonsets], verbs: ["*"]`, "create pods"},
		{`apiGroups: [batch], resources: [cronjobs], verbs: [create]`, "create pods"},
		{`apiGroups: ["*"], resources: ["*"], verbs: ["*"]`, "do anything"},
		{`apiGroups: [rbac.authorization.k8s.io], resources: ["*"], verbs: ["*"]`, "change its own permissions"},
		// Kubernetes matches an empty name against requests that carry none, such as list.
		{`apiGroups: [""], resources: [secrets], resourceNames: [""], verbs: [list]`, "read secrets"},

		{`apiGroups: [""], resources: [secrets], resourceNames: [tls], verbs: [get]`, ""},
		{`apiGroups: [""], resources: [secrets], verbs: [create]`, ""},
		{`apiGroups: [""], resources: [pods], verbs: [get, list]`, ""},
		{`apiGroups: [example.com], resources: [secrets], verbs: [get]`, ""},
		{`apiGroups: [example.com], resources: ["*"], verbs: ["*"]`, ""}, // an operator's own types
		{`nonResourceURLs: ["*"], verbs: ["*"]`, ""},
	} {
		got := rule008(t, pod(""), binding("ClusterRoleBinding", "", toR, toDefault), role("ClusterRole", tt.rule))
		switch {
		case tt.want == "" && len(got) != 0:
			t.Errorf("%s: unexpected %q", tt.rule, got[0].Message)
		case tt.want != "" && (len(got) != 1 || !strings.Contains(got[0].Message, tt.want)):
			t.Errorf("%s: got %v, want %q", tt.rule, got, tt.want)
		}
	}
}

// Which objects are linked.
func TestRule008Links(t *testing.T) {
	crb := func(ref, subject string) string { return binding("ClusterRoleBinding", "", ref, subject) }
	bound := crb(toR, toDefault)
	secrets := role("ClusterRole", readSecrets)
	sa := func(extra string) string {
		return "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: default}\n" + extra
	}
	projected := func(source string) string {
		return pod("automountServiceAccountToken: false, volumes: [{name: t, projected: {sources: [{serviceAccountToken: " + source + "}]}}]")
	}

	for name, tt := range map[string]struct {
		docs []string
		want int
	}{
		"no account means default":       {[]string{pod(""), bound, secrets}, 1},
		"other account":                  {[]string{pod("serviceAccountName: app"), bound, secrets}, 0},
		"deprecated serviceAccount":      {[]string{pod("serviceAccount: app"), crb(toR, "kind: ServiceAccount, name: app, namespace: default"), secrets}, 1},
		"other namespace":                {[]string{pod(""), crb(toR, "kind: ServiceAccount, name: default, namespace: x"), secrets}, 0},
		"account bound as a user":        {[]string{pod(""), crb(toR, "kind: User, name: 'system:serviceaccount:default:default'"), secrets}, 1},
		"other user":                     {[]string{pod(""), crb(toR, "kind: User, name: default"), secrets}, 0},
		"built-in cluster-admin":         {[]string{pod(""), crb("kind: ClusterRole, name: cluster-admin", toDefault)}, 1},
		"built-in edit":                  {[]string{pod(""), crb("kind: ClusterRole, name: edit", toDefault)}, 1},
		"built-in view":                  {[]string{pod(""), crb("kind: ClusterRole, name: view", toDefault)}, 0},
		"pod turns token off":            {[]string{pod("automountServiceAccountToken: no"), bound, secrets}, 0},
		"account turns token off":        {[]string{pod(""), sa("automountServiceAccountToken: false\n"), bound, secrets}, 0},
		"pod overrides account":          {[]string{pod("automountServiceAccountToken: true"), sa("automountServiceAccountToken: false\n"), bound, secrets}, 1},
		"one copy of account has token":  {[]string{pod(""), sa("automountServiceAccountToken: false\n"), sa(""), bound, secrets}, 1},
		"token in a projected volume":    {[]string{projected("{path: token}"), bound, secrets}, 1},
		"projected for another audience": {[]string{projected("{path: token, audience: vault}"), bound, secrets}, 0},
		"role copies, second dangerous":  {[]string{pod(""), bound, role("ClusterRole", `apiGroups: [""], resources: [pods], verbs: [get]`), secrets}, 1},
		"RoleBinding to ClusterRole":     {[]string{pod(""), binding("RoleBinding", "", toR, toDefault), secrets}, 1},
		"Role in the binding namespace":  {[]string{pod(""), binding("RoleBinding", "", "kind: Role, name: r", toDefault), role("Role", readSecrets)}, 1},
		"Role in another namespace":      {[]string{pod(""), binding("RoleBinding", ", namespace: x", "kind: Role, name: r", toDefault), role("Role", readSecrets)}, 0},
		"Role is not a ClusterRole":      {[]string{pod(""), bound, role("Role", readSecrets)}, 0},
		"same kind, other API group":     {[]string{pod(""), bound, strings.Replace(secrets, "rbac.authorization.k8s.io", "example.com", 1)}, 0},
		"two bindings, one finding":      {[]string{pod(""), bound, bound, secrets}, 1},
	} {
		if got := rule008(t, tt.docs...); len(got) != tt.want {
			t.Errorf("%s: %d findings, want %d: %v", name, len(got), tt.want, got)
		}
	}
}

// A workload kind that is not followed would hide the path.
func TestRule008Workloads(t *testing.T) {
	for _, kind := range []string{
		"v1 ReplicationController", "apps/v1 Deployment", "apps/v1 StatefulSet", "apps/v1 DaemonSet",
		"apps/v1 ReplicaSet", "batch/v1 Job", "batch/v1 CronJob",
	} {
		version, name, _ := strings.Cut(kind, " ")
		spec := "template: {spec: {serviceAccountName: app}}"
		if name == "CronJob" {
			spec = "jobTemplate: {spec: {" + spec + "}}"
		}
		got := rule008(t, "apiVersion: "+version+"\nkind: "+name+"\nmetadata: {name: w}\nspec: {"+spec+"}\n",
			binding("ClusterRoleBinding", "", toR, "kind: ServiceAccount, name: app, namespace: default"), role("ClusterRole", readSecrets))
		if len(got) != 1 {
			t.Errorf("%s: %d findings, want 1", kind, len(got))
		}
	}
}

func TestRule008ReportsEveryHop(t *testing.T) {
	got := rule008(t, pod(""),
		"# comment\napiVersion: v1\nkind: ServiceAccount\nmetadata: {name: default}\n",
		binding("ClusterRoleBinding", "", toR, toDefault),
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: r}\nrules:\n  - {apiGroups: [apps], resources: [x], verbs: [get]}\n  - {"+readSecrets+"}\n")
	if len(got) != 1 {
		t.Fatalf("got %v", got)
	}
	if got[0].TargetFile != "0.yml" || got[0].Line != 1 {
		t.Errorf("finding at %s:%d, want the pod", got[0].TargetFile, got[0].Line)
	}
	var hops []string
	for _, r := range got[0].Related {
		hops = append(hops, fmt.Sprintf("%s:%d", r.File, r.Line))
	}
	if want := "1.yml:2 2.yml:1 3.yml:6"; strings.Join(hops, " ") != want {
		t.Errorf("hops %v, want %s", hops, want)
	}
}

// kubectl rejects this manifest, and guessing at it could hide a path.
func TestRule008RejectsWrongTypes(t *testing.T) {
	objs := parseManifests(t, role("ClusterRole", "apiGroups: [''], resources: secrets, verbs: [get]"))
	if _, err := (&Rule008RBACPath{}).Evaluate(&ScanContext{Kubernetes: objs}); err == nil || !strings.Contains(err.Error(), "0.yml") {
		t.Errorf("got %v, want an error naming the file", err)
	}
}

func TestUnresolvedRoles(t *testing.T) {
	aggregated := "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: agg}\naggregationRule: {clusterRoleSelectors: []}\n"
	got, err := UnresolvedRoles(parseManifests(t,
		binding("ClusterRoleBinding", "", "kind: ClusterRole, name: elsewhere", toDefault),
		binding("ClusterRoleBinding", "", toR, toDefault),
		binding("ClusterRoleBinding", "", "kind: ClusterRole, name: cluster-admin", toDefault),
		role("ClusterRole", readSecrets),
		aggregated,
		binding("ClusterRoleBinding", "", "kind: ClusterRole, name: agg", toDefault),
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].File != "0.yml" || !strings.Contains(got[0].Message, "elsewhere") ||
		got[1].File != "5.yml" || !strings.Contains(got[1].Message, "agg") {
		t.Errorf("got %v", got)
	}
}
