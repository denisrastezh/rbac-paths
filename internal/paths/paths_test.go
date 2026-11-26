package paths

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
	"github.com/denisrastezh/rbac-paths/internal/rbac"
)

func TestImplies(t *testing.T) {
	sec := func(ns string, names ...string) Target {
		t := Target{Kind: TSecrets, Namespace: ns, Resource: "secrets"}
		if len(names) > 0 {
			t.Names = names
		}
		return t
	}
	ca := Target{Kind: TClusterAdmin}
	cases := []struct {
		a, b Target
		want bool
	}{
		{ca, sec("a"), true},
		{ca, Target{Kind: TNodesProxy, Resource: "nodes/proxy"}, true},
		{sec(""), sec("a"), true},
		{sec(""), sec("a", "x"), true},
		{sec("a"), sec("a", "x"), true},
		{sec("a"), sec("b"), false},
		{sec("a"), sec(""), false},
		{sec("a", "x"), sec("a"), false},
		{sec("a", "x", "y"), sec("a", "x"), true},
		{sec("a", "x"), sec("a", "x", "y"), false},
		{sec("", "x"), sec("a", "x"), true},
		{sec("a"), ca, false},
		{Target{Kind: TPodsExec, Namespace: "a", Resource: "pods/exec"}, Target{Kind: TPodsExec, Namespace: "a", Resource: "pods/attach"}, false},
		{Target{Kind: TBind, Resource: "roles"}, Target{Kind: TEscalate, Resource: "roles"}, false},
	}
	for i, c := range cases {
		if got := c.a.Implies(c.b); got != c.want {
			t.Errorf("case %d: %s implies %s = %v", i, c.a.Key(), c.b.Key(), got)
		}
	}
}

func TestTargetText(t *testing.T) {
	cases := map[string]Target{
		"cluster-admin":                                   {Kind: TClusterAdmin},
		"read Secrets in every namespace":                 {Kind: TSecrets, Resource: "secrets"},
		"read Secrets named a, b in namespace n":          {Kind: TSecrets, Namespace: "n", Resource: "secrets", Names: []string{"a", "b"}},
		"exec into pods in namespace n":                   {Kind: TPodsExec, Namespace: "n", Resource: "pods/exec"},
		"attach to pods in every namespace":               {Kind: TPodsExec, Resource: "pods/attach"},
		"bind clusterroles named admin in namespace n":    {Kind: TBind, Namespace: "n", Resource: "clusterroles", Names: []string{"admin"}},
		"escalate roles in namespace n":                   {Kind: TEscalate, Namespace: "n", Resource: "roles"},
		"impersonate users":                               {Kind: TImpersonate, Resource: "users"},
		"impersonate service accounts in every namespace": {Kind: TImpersonate, Resource: "serviceaccounts"},
		"kubelet API of every node":                       {Kind: TNodesProxy, Resource: "nodes/proxy"},
		"kubelet API of nodes named n1":                   {Kind: TNodesProxy, Resource: "nodes/proxy", Names: []string{"n1"}},
		"write rolebindings in namespace n":               {Kind: TRBACWrite, Namespace: "n", Resource: "rolebindings"},
		"write clusterroles":                              {Kind: TRBACWrite, Resource: "clusterroles"},
		"write mutatingwebhookconfigurations":             {Kind: TWebhookWrite, Resource: "mutatingwebhookconfigurations"},
		"other":                                           {Kind: "other"},
	}
	for want, tg := range cases {
		if got := tg.Text(); got != want {
			t.Errorf("%+v: got %q want %q", tg, got, want)
		}
	}
}

func TestTechniques(t *testing.T) {
	kinds := TargetKinds()
	if len(kinds) != 9 {
		t.Fatalf("target kinds %v", kinds)
	}
	ids := map[string]bool{}
	for _, tq := range Techniques {
		if ids[tq.ID] {
			t.Errorf("duplicate technique %s", tq.ID)
		}
		ids[tq.ID] = true
		if tq.Title == "" || tq.Requires == "" || tq.Why == "" || !strings.HasPrefix(tq.Source, "https://") {
			t.Errorf("technique %s is missing a field or a citation", tq.ID)
		}
		if got, ok := TechniqueByID(tq.ID); !ok || got.ID != tq.ID {
			t.Errorf("TechniqueByID(%s)", tq.ID)
		}
	}
	if _, ok := TechniqueByID("nope"); ok {
		t.Error("unknown technique found")
	}
	// Every check names a known technique.
	for _, c := range checks {
		if !ids[c.technique] {
			t.Errorf("check uses unknown technique %s", c.technique)
		}
	}
}

func grant(subject k8s.Subject, scope, role string, rules ...k8s.PolicyRule) (k8s.Role, k8s.Binding) {
	r := k8s.Role{Kind: k8s.KindClusterRole, Meta: k8s.Meta{Name: role}, Rules: rules}
	b := k8s.Binding{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: role}, RoleRef: k8s.RoleRef{Kind: k8s.KindClusterRole, Name: role}, Subjects: []k8s.Subject{subject}}
	if scope != "" {
		b.Kind = k8s.KindRoleBinding
		b.Meta.Namespace = scope
	}
	return r, b
}

func search(t *testing.T, c *k8s.Cluster, opt Options) *Result {
	t.Helper()
	idx, err := rbac.Resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Build(c, idx)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Search(context.Background(), g, opt)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestMaxFindingsAndSubjects(t *testing.T) {
	c := &k8s.Cluster{}
	for i := 0; i < 20; i++ {
		r, b := grant(k8s.Subject{Kind: "User", Name: fmt.Sprintf("u%02d", i)}, "", fmt.Sprintf("r%02d", i),
			k8s.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}})
		c.Roles = append(c.Roles, r)
		c.Bindings = append(c.Bindings, b)
	}
	res := search(t, c, Options{MaxFindings: 5})
	if !res.Truncated || len(res.Findings) != 5 {
		t.Fatalf("truncated %v, %d findings", res.Truncated, len(res.Findings))
	}
	res = search(t, c, Options{Subjects: []string{"user/u07", "user/nope"}})
	if len(res.Findings) != 1 || res.Findings[0].Subject.ID != "user/u07" || res.Truncated {
		t.Fatalf("subject filter: %+v", res.Findings)
	}
	res = search(t, c, Options{})
	if len(res.Findings) != 20 || res.Truncated {
		t.Fatalf("defaults: %d", len(res.Findings))
	}
}

func TestMorePaths(t *testing.T) {
	c := &k8s.Cluster{}
	for i := 0; i < 5; i++ {
		r, b := grant(k8s.Subject{Kind: "User", Name: "u"}, "", fmt.Sprintf("r%d", i),
			k8s.PolicyRule{Verbs: []string{"list"}, APIGroups: []string{""}, Resources: []string{"secrets"}})
		c.Roles = append(c.Roles, r)
		c.Bindings = append(c.Bindings, b)
	}
	for _, tc := range []struct {
		max  int
		more bool
	}{{1, true}, {4, true}, {5, false}, {9, false}} {
		res := search(t, c, Options{MaxPaths: tc.max})
		f := res.Findings[0]
		want := tc.max
		if want > 5 {
			want = 5
		}
		if len(f.Paths) != want || f.MorePaths != tc.more {
			t.Errorf("max %d: %d paths, more %v", tc.max, len(f.Paths), f.MorePaths)
		}
	}
}

func TestSearchCancelled(t *testing.T) {
	r, b := grant(k8s.Subject{Kind: "User", Name: "u"}, "", "r", k8s.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}})
	c := &k8s.Cluster{Roles: []k8s.Role{r}, Bindings: []k8s.Binding{b}}
	idx, _ := rbac.Resolve(c)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g, _ := Build(c, idx)
	if _, err := Search(ctx, g, Options{}); err == nil {
		t.Fatal("a cancelled search returned no error")
	}
}

// A large cycle of service accounts that can each mint the next one's
// token must finish quickly and report each target once.
func TestLargeCycleIsBounded(t *testing.T) {
	c := &k8s.Cluster{}
	const n = 400
	for i := 0; i < n; i++ {
		ns := fmt.Sprintf("ns%03d", i)
		next := fmt.Sprintf("ns%03d", (i+1)%n)
		c.ServiceAccounts = append(c.ServiceAccounts, k8s.ServiceAccount{Meta: k8s.Meta{Name: "sa", Namespace: ns}})
		r, b := grant(k8s.Subject{Kind: "ServiceAccount", Name: "sa", Namespace: ns}, next, "mint-"+ns,
			k8s.PolicyRule{Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}, ResourceNames: []string{"sa"}})
		b.Meta.Name = "mint-" + ns
		c.Roles = append(c.Roles, r)
		c.Bindings = append(c.Bindings, b)
	}
	r, b := grant(k8s.Subject{Kind: "ServiceAccount", Name: "sa", Namespace: "ns000"}, "", "admin", k8s.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}})
	c.Roles = append(c.Roles, r)
	c.Bindings = append(c.Bindings, b)
	res := search(t, c, Options{})
	if len(res.Findings) != n {
		t.Fatalf("want %d findings (every account reaches cluster-admin), got %d", n, len(res.Findings))
	}
	for _, f := range res.Findings {
		if f.Target.Kind != TClusterAdmin {
			t.Fatalf("unexpected target %s", f.Target.Key())
		}
	}
	// ns001 is one hop short of ns000 the long way round.
	for _, f := range res.Findings {
		if f.Subject.ID == "sa/ns001/sa" && f.Length != n {
			t.Fatalf("sa/ns001/sa: length %d, want %d", f.Length, n)
		}
	}
}

func TestGroupMembers(t *testing.T) {
	c := &k8s.Cluster{}
	for i := 0; i < 12; i++ {
		c.ServiceAccounts = append(c.ServiceAccounts, k8s.ServiceAccount{Meta: k8s.Meta{Name: fmt.Sprintf("s%02d", i), Namespace: "a"}})
	}
	for _, grp := range []string{"system:serviceaccounts:a", "system:serviceaccounts", "system:authenticated", "system:unauthenticated", "idp-group"} {
		r, b := grant(k8s.Subject{Kind: "Group", Name: grp}, "", "r-"+grp, k8s.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{grp}})
		c.Roles = append(c.Roles, r)
		c.Bindings = append(c.Bindings, b)
	}
	res := search(t, c, Options{})
	notes := map[string]*Members{}
	for _, f := range res.Findings {
		notes[f.Subject.ID] = f.Subject.Members
		if !strings.HasPrefix(f.Subject.ID, "group/") {
			t.Errorf("only groups should have findings, got %s", f.Subject.ID)
		}
	}
	if m := notes["group/system:serviceaccounts:a"]; m == nil || len(m.IDs) != maxMembersShown || m.More != 3 {
		t.Errorf("namespace group members %+v", m)
	}
	for _, g := range []string{"system:serviceaccounts", "system:authenticated", "system:unauthenticated", "idp-group"} {
		if m := notes["group/"+g]; m == nil || m.Note == "" || len(m.IDs) != 0 {
			t.Errorf("%s members %+v", g, m)
		}
	}
}

func TestMemberGroups(t *testing.T) {
	cases := map[rbac.Principal][]string{
		{Kind: rbac.PrincipalServiceAccount, Namespace: "n", Name: "x"}: {GroupAllServiceAccounts, "system:serviceaccounts:n", GroupAuthenticated},
		{Kind: rbac.PrincipalUser, Name: "alice"}:                       {GroupAuthenticated},
		{Kind: rbac.PrincipalUser, Name: UserAnonymous}:                 {GroupUnauthenticated},
		{Kind: rbac.PrincipalGroup, Name: "system:serviceaccounts:n"}:   {GroupAllServiceAccounts, GroupAuthenticated},
		{Kind: rbac.PrincipalGroup, Name: GroupAllServiceAccounts}:      {GroupAuthenticated},
		{Kind: rbac.PrincipalGroup, Name: "devs"}:                       {GroupAuthenticated},
		{Kind: rbac.PrincipalGroup, Name: GroupAuthenticated}:           nil,
		{Kind: rbac.PrincipalGroup, Name: GroupUnauthenticated}:         nil,
	}
	for p, want := range cases {
		if got := MemberGroups(p); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v want %v", p.ID(), got, want)
		}
	}
}

// A graph past MaxEdges is refused instead of growing without bound.
func TestGraphEdgeLimit(t *testing.T) {
	c := &k8s.Cluster{}
	// Every service account may mint a token for every other one: n*n steps.
	const n = 1500
	for i := 0; i < n; i++ {
		c.ServiceAccounts = append(c.ServiceAccounts, k8s.ServiceAccount{Meta: k8s.Meta{Name: fmt.Sprintf("s%d", i), Namespace: "n"}})
	}
	r, b := grant(k8s.Subject{Kind: "Group", Name: "system:serviceaccounts:n"}, "n", "mint",
		k8s.PolicyRule{Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}})
	c.Roles = []k8s.Role{r}
	for i := 0; i < n; i++ {
		bb := b
		bb.Meta.Name = fmt.Sprintf("mint-%d", i)
		bb.Subjects = []k8s.Subject{{Kind: "ServiceAccount", Name: fmt.Sprintf("s%d", i), Namespace: "n"}}
		c.Bindings = append(c.Bindings, bb)
	}
	idx, err := rbac.Resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(c, idx); err != ErrGraphTooLarge {
		t.Fatalf("got %v, want ErrGraphTooLarge", err)
	}
}
