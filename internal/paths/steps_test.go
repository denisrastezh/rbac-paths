package paths

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
	"github.com/denisrastezh/rbac-paths/internal/rbac"
)

func boolPtr(b bool) *bool { return &b }

// edgesFrom lists the targets of a node's edges of one technique.
func edgesFrom(g *Graph, from, technique string) []string {
	var out []string
	for _, e := range g.out[g.index[from]] {
		if e.step.Technique == technique {
			out = append(out, e.step.To)
		}
	}
	sort.Strings(out)
	return out
}

func build(t *testing.T, c *k8s.Cluster) *Graph {
	t.Helper()
	idx, err := rbac.Resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Build(c, idx)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// Exec reads the token of a running pod only: the pod's own
// automountServiceAccountToken wins over its service account's, and only
// the named pods count when the rule has resourceNames.
func TestExecTokenRules(t *testing.T) {
	exec := func(names ...string) (k8s.Role, k8s.Binding) {
		return grant(k8s.Subject{Kind: "User", Name: "dev"}, "n", "exec",
			k8s.PolicyRule{Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"pods/exec", "pods/attach"}, ResourceNames: names})
	}
	pods := []k8s.Pod{
		{Meta: k8s.Meta{Name: "running", Namespace: "n"}, ServiceAccountName: "s-running", Phase: "Running"},
		{Meta: k8s.Meta{Name: "no-phase", Namespace: "n"}, ServiceAccountName: "s-nophase"},
		{Meta: k8s.Meta{Name: "unknown", Namespace: "n"}, ServiceAccountName: "s-unknown", Phase: "Unknown"},
		{Meta: k8s.Meta{Name: "pending", Namespace: "n"}, ServiceAccountName: "s-pending", Phase: "Pending"},
		{Meta: k8s.Meta{Name: "done", Namespace: "n"}, ServiceAccountName: "s-done", Phase: "Succeeded"},
		{Meta: k8s.Meta{Name: "failed", Namespace: "n"}, ServiceAccountName: "s-failed", Phase: "Failed"},
		{Meta: k8s.Meta{Name: "pod-off", Namespace: "n"}, ServiceAccountName: "s-podoff", AutomountToken: boolPtr(false)},
		{Meta: k8s.Meta{Name: "sa-off", Namespace: "n"}, ServiceAccountName: "s-saoff"},
		{Meta: k8s.Meta{Name: "pod-on", Namespace: "n"}, ServiceAccountName: "s-podon", AutomountToken: boolPtr(true)},
		{Meta: k8s.Meta{Name: "other-ns", Namespace: "m"}, ServiceAccountName: "s-other"},
		{Meta: k8s.Meta{Name: "twin", Namespace: "n"}, ServiceAccountName: "s-running"},
	}
	sas := []k8s.ServiceAccount{
		{Meta: k8s.Meta{Name: "s-saoff", Namespace: "n"}, AutomountToken: boolPtr(false)},
		{Meta: k8s.Meta{Name: "s-podon", Namespace: "n"}, AutomountToken: boolPtr(false)},
	}
	r, b := exec()
	g := build(t, &k8s.Cluster{Pods: pods, ServiceAccounts: sas, Roles: []k8s.Role{r}, Bindings: []k8s.Binding{b}})
	got := strings.Join(edgesFrom(g, "user/dev", SExecToken), " ")
	want := "sa/n/s-nophase sa/n/s-podon sa/n/s-running sa/n/s-unknown"
	if got != want {
		t.Fatalf("exec-token edges:\n got %s\nwant %s", got, want)
	}

	r, b = exec("no-phase", "absent")
	g = build(t, &k8s.Cluster{Pods: pods, ServiceAccounts: sas, Roles: []k8s.Role{r}, Bindings: []k8s.Binding{b}})
	if got := strings.Join(edgesFrom(g, "user/dev", SExecToken), " "); got != "sa/n/s-nophase" {
		t.Fatalf("named exec edges: %s", got)
	}
}

func TestTokenRequestNames(t *testing.T) {
	sas := []k8s.ServiceAccount{{Meta: k8s.Meta{Name: "a", Namespace: "n"}}, {Meta: k8s.Meta{Name: "b", Namespace: "n"}}, {Meta: k8s.Meta{Name: "c", Namespace: "m"}}}
	for _, tc := range []struct {
		scope string
		names []string
		want  string
	}{
		{"n", nil, "sa/n/a sa/n/b sa/n/default"},
		{"n", []string{"b", "zz"}, "sa/n/b"},
		{"", []string{"c"}, "sa/m/c"},
		{"", nil, "sa/m/c sa/m/default sa/n/a sa/n/b sa/n/default"},
	} {
		r, b := grant(k8s.Subject{Kind: "User", Name: "minter"}, tc.scope, "mint",
			k8s.PolicyRule{Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}, ResourceNames: tc.names})
		g := build(t, &k8s.Cluster{ServiceAccounts: sas, Roles: []k8s.Role{r}, Bindings: []k8s.Binding{b}})
		if got := strings.Join(edgesFrom(g, "user/minter", STokenRequest), " "); got != tc.want {
			t.Errorf("scope %q names %v: got %s want %s", tc.scope, tc.names, got, tc.want)
		}
	}
}

// Every workload kind gives one edge per grant, to the namespace's pods,
// or to every namespace for a cluster-wide grant.
func TestWorkloadEdges(t *testing.T) {
	r, b := grant(k8s.Subject{Kind: "User", Name: "dep"}, "", "deploy",
		k8s.PolicyRule{Verbs: []string{"create"}, APIGroups: []string{"apps", "batch"}, Resources: []string{"deployments", "jobs", "daemonsets"}})
	r2, b2 := grant(k8s.Subject{Kind: "User", Name: "dep"}, "n", "pods",
		k8s.PolicyRule{Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"pods", "replicationcontrollers"}})
	g := build(t, &k8s.Cluster{
		ServiceAccounts: []k8s.ServiceAccount{{Meta: k8s.Meta{Name: "x", Namespace: "n"}}, {Meta: k8s.Meta{Name: "y", Namespace: "m"}}},
		Roles:           []k8s.Role{r, r2}, Bindings: []k8s.Binding{b, b2},
	})
	if got := strings.Join(edgesFrom(g, "user/dep", SWorkloadCreate), " "); got != "pods-in/* pods-in/n" {
		t.Fatalf("workload edges: %s", got)
	}
	if got := strings.Join(edgesFrom(g, "pods-in/*", SMountToken), " "); got != "sa/m/default sa/m/y sa/n/default sa/n/x" {
		t.Fatalf("cluster hub tokens: %s", got)
	}
	if got := strings.Join(edgesFrom(g, "pods-in/n", SMountToken), " "); got != "sa/n/default sa/n/x" {
		t.Fatalf("namespace hub tokens: %s", got)
	}
}

// A dump joined from two files can repeat a binding name with another
// roleRef. Each copy must keep its own role's rules.
func TestRepeatedBindingNameKeepsEachRole(t *testing.T) {
	r1, b1 := grant(k8s.Subject{Kind: "User", Name: "u"}, "", "secrets-reader",
		k8s.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}})
	r2, b2 := grant(k8s.Subject{Kind: "User", Name: "u"}, "", "proxy",
		k8s.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"nodes/proxy"}})
	b1.Meta.Name, b2.Meta.Name = "same", "same"
	res := search(t, &k8s.Cluster{Roles: []k8s.Role{r1, r2}, Bindings: []k8s.Binding{b1, b2}}, Options{})
	var kinds []string
	for _, f := range res.Findings {
		kinds = append(kinds, f.Target.Kind+"@"+f.Paths[0][0].Rule.Role.Name)
	}
	sort.Strings(kinds)
	if strings.Join(kinds, " ") != "nodes-proxy@proxy secrets@secrets-reader" {
		t.Fatalf("got %v", kinds)
	}
}

// Fix class from FuzzSearch/f727f9e28bc3c81c: a subject must not get a
// finding for a target when a stronger target is reached in as few steps
// through a group. 6 target pairs x 3 groups x 3 chain lengths = 54
// variants.
func TestDominanceThroughGroups(t *testing.T) {
	type pair struct {
		name         string
		strongScope  string
		strong, weak k8s.PolicyRule
		strongKind   string
		weakKind     string
	}
	r := func(verbs, groups, res, names []string) k8s.PolicyRule {
		return k8s.PolicyRule{Verbs: verbs, APIGroups: groups, Resources: res, ResourceNames: names}
	}
	s := func(x ...string) []string { return x }
	pairs := []pair{
		{"admin over secrets", "", r(s("*"), s("*"), s("*"), nil), r(s("get"), s(""), s("secrets"), nil), TClusterAdmin, TSecrets},
		{"cluster secrets over named", "", r(s("list"), s(""), s("secrets"), nil), r(s("get"), s(""), s("secrets"), s("db")), TSecrets, TSecrets},
		{"cluster impersonation over namespace", "", r(s("impersonate"), s(""), s("serviceaccounts"), nil), r(s("impersonate"), s(""), s("serviceaccounts"), nil), TImpersonate, TImpersonate},
		{"cluster exec over named pod", "", r(s("create"), s(""), s("pods/exec"), nil), r(s("create"), s(""), s("pods/exec"), s("p")), TPodsExec, TPodsExec},
		{"namespace secrets over named", "n", r(s("watch"), s(""), s("secrets"), nil), r(s("get"), s(""), s("secrets"), s("db")), TSecrets, TSecrets},
		{"cluster bind over named", "", r(s("bind"), s(groupRBAC), s("clusterroles"), nil), r(s("bind"), s(groupRBAC), s("clusterroles"), s("admin")), TBind, TBind},
	}
	groups := []string{"system:serviceaccounts", "system:authenticated", "system:serviceaccounts:n"}
	variants := 0
	for _, p := range pairs {
		for _, grp := range groups {
			for hops := 0; hops <= 2; hops++ {
				variants++
				name := fmt.Sprintf("%s/%s/%d hops", p.name, grp, hops)
				c := &k8s.Cluster{}
				role := func(n string, rule k8s.PolicyRule) {
					c.Roles = append(c.Roles, k8s.Role{Kind: k8s.KindClusterRole, Meta: k8s.Meta{Name: n}, Rules: []k8s.PolicyRule{rule}})
				}
				bind := func(n, ns, roleName string, sub k8s.Subject) {
					b := k8s.Binding{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: n}, RoleRef: k8s.RoleRef{Kind: k8s.KindClusterRole, Name: roleName}, Subjects: []k8s.Subject{sub}}
					if ns != "" {
						b.Kind, b.Meta.Namespace = k8s.KindRoleBinding, ns
					}
					c.Bindings = append(c.Bindings, b)
				}
				role("strong", p.strong)
				bind("strong", p.strongScope, "strong", k8s.Subject{Kind: "Group", Name: grp})
				role("weak", p.weak)
				// The chain: s -> t1 -> ... -> t<hops>, each minting the next
				// token, and the last holding the weak grant in namespace n.
				chain := []string{"s"}
				for i := 1; i <= hops; i++ {
					chain = append(chain, fmt.Sprintf("t%d", i))
				}
				for _, a := range chain {
					c.ServiceAccounts = append(c.ServiceAccounts, k8s.ServiceAccount{Meta: k8s.Meta{Name: a, Namespace: "n"}})
				}
				for i := 0; i < hops; i++ {
					rn := "mint-" + chain[i+1]
					role(rn, r(s("create"), s(""), s("serviceaccounts/token"), s(chain[i+1])))
					bind(rn, "n", rn, k8s.Subject{Kind: "ServiceAccount", Name: chain[i], Namespace: "n"})
				}
				bind("weak", "n", "weak", k8s.Subject{Kind: "ServiceAccount", Name: chain[hops], Namespace: "n"})

				res := search(t, c, Options{})
				var weakForS, strongForGroup bool
				for _, f := range res.Findings {
					if f.Subject.ID == "sa/n/s" && f.Target.Kind == p.weakKind && (p.weakKind != p.strongKind || f.Target.Names != nil || f.Target.Namespace != "") {
						weakForS = true
					}
					if f.Subject.ID == "group/"+grp && f.Target.Kind == p.strongKind {
						strongForGroup = true
					}
				}
				// Through the group the strong target is 2 steps away, the
				// weak one hops+1.
				if wantWeak := hops+1 < 2; weakForS != wantWeak {
					t.Errorf("%s: weak finding for sa/n/s = %v, want %v", name, weakForS, wantWeak)
				}
				if !strongForGroup {
					t.Errorf("%s: group/%s has no %s finding", name, grp, p.strongKind)
				}
			}
		}
	}
	if variants < 30 {
		t.Fatalf("only %d variants", variants)
	}
}

func TestParseSubject(t *testing.T) {
	sa := func(ns, name string) rbac.Principal {
		return rbac.Principal{Kind: rbac.PrincipalServiceAccount, Namespace: ns, Name: name}
	}
	good := map[string]rbac.Principal{
		"sa/ci/builder":                     sa("ci", "builder"),
		"user/alice":                        {Kind: rbac.PrincipalUser, Name: "alice"},
		"user/system:anonymous":             {Kind: rbac.PrincipalUser, Name: UserAnonymous},
		"user/system:serviceaccount:ci:bot": sa("ci", "bot"),
		"user/system:serviceaccount:ci":     {Kind: rbac.PrincipalUser, Name: "system:serviceaccount:ci"},
		"user/system:serviceaccount::bot":   {Kind: rbac.PrincipalUser, Name: "system:serviceaccount::bot"},
		"user/system:serviceaccount:ci:":    {Kind: rbac.PrincipalUser, Name: "system:serviceaccount:ci:"},
		"user/system:serviceaccount:ci:a:b": {Kind: rbac.PrincipalUser, Name: "system:serviceaccount:ci:a:b"},
		"group/devs":                        {Kind: rbac.PrincipalGroup, Name: "devs"},
		"group/system:serviceaccounts:ci":   {Kind: rbac.PrincipalGroup, Name: "system:serviceaccounts:ci"},
	}
	for id, want := range good {
		got, ok := parseSubject(id)
		if !ok || got != want {
			t.Errorf("parseSubject(%q) = %+v, %v; want %+v", id, got, ok, want)
		}
	}
	for _, id := range []string{"", "sa", "sa/", "sa/ci", "sa/ci/", "sa//x", "user/", "group/", "node/x", "nobody"} {
		if _, ok := parseSubject(id); ok {
			t.Errorf("parseSubject(%q) accepted", id)
		}
	}
}

// ImpliesKind is Implies at the level of kinds: t implies some target of
// kind k exactly when ImpliesKind says so.
func TestImpliesKindAgreesWithImplies(t *testing.T) {
	kinds := TargetKinds()
	for _, a := range kinds {
		for _, b := range kinds {
			ta := Target{Kind: a, Resource: "r"}
			tb := Target{Kind: b, Resource: "r"}
			if got, want := ta.ImpliesKind(b), ta.Implies(tb); got != want {
				t.Errorf("%s ImpliesKind(%s) = %v, Implies = %v", a, b, got, want)
			}
		}
	}
}
