package rbac

import (
	"fmt"
	"slices"
	"testing"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
)

func rule(verbs, groups, resources, names []string) k8s.PolicyRule {
	return k8s.PolicyRule{Verbs: verbs, APIGroups: groups, Resources: resources, ResourceNames: names}
}

func l(s ...string) []string { return s }

type matchCase struct {
	name string
	rule k8s.PolicyRule
	req  Request
	want bool
}

// Verb matching: exact, wildcard, case and near-miss spellings.
var verbCases = []matchCase{
	{"exact get", rule(l("get"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"exact list", rule(l("list"), l(""), l("secrets"), nil), Request{Verb: "list", Resource: "secrets"}, true},
	{"exact watch", rule(l("watch"), l(""), l("secrets"), nil), Request{Verb: "watch", Resource: "secrets"}, true},
	{"exact create", rule(l("create"), l(""), l("pods"), nil), Request{Verb: "create", Resource: "pods"}, true},
	{"exact bind", rule(l("bind"), l(groupRBACTest), l("roles"), nil), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "roles"}, true},
	{"exact escalate", rule(l("escalate"), l(groupRBACTest), l("roles"), nil), Request{Verb: "escalate", APIGroup: groupRBACTest, Resource: "roles"}, true},
	{"exact impersonate", rule(l("impersonate"), l(""), l("users"), nil), Request{Verb: "impersonate", Resource: "users"}, true},
	{"star verb", rule(l("*"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"star verb create", rule(l("*"), l(""), l("pods"), nil), Request{Verb: "create", Resource: "pods"}, true},
	{"star among others", rule(l("get", "*"), l(""), l("pods"), nil), Request{Verb: "patch", Resource: "pods"}, true},
	{"second verb", rule(l("get", "list"), l(""), l("secrets"), nil), Request{Verb: "list", Resource: "secrets"}, true},
	{"third verb", rule(l("get", "list", "watch"), l(""), l("secrets"), nil), Request{Verb: "watch", Resource: "secrets"}, true},
	{"other verb", rule(l("get"), l(""), l("secrets"), nil), Request{Verb: "list", Resource: "secrets"}, false},
	{"no verbs", rule(nil, l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"empty verb string", rule(l(""), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"upper case verb", rule(l("GET"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"mixed case verb", rule(l("Create"), l(""), l("pods"), nil), Request{Verb: "create", Resource: "pods"}, false},
	{"verb prefix", rule(l("ge"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"verb suffix space", rule(l("get "), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"verb leading space", rule(l(" get"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"verb glob", rule(l("g*"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"double star", rule(l("**"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"star with space", rule(l(" *"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"update not patch", rule(l("update"), l(""), l("pods"), nil), Request{Verb: "patch", Resource: "pods"}, false},
	{"patch not update", rule(l("patch"), l(""), l("pods"), nil), Request{Verb: "update", Resource: "pods"}, false},
	{"delete not create", rule(l("delete"), l(""), l("pods"), nil), Request{Verb: "create", Resource: "pods"}, false},
	{"deletecollection not delete", rule(l("deletecollection"), l(""), l("pods"), nil), Request{Verb: "delete", Resource: "pods"}, false},
	{"bind not escalate", rule(l("bind"), l(groupRBACTest), l("roles"), nil), Request{Verb: "escalate", APIGroup: groupRBACTest, Resource: "roles"}, false},
	{"escalate not bind", rule(l("escalate"), l(groupRBACTest), l("roles"), nil), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "roles"}, false},
	{"get not impersonate", rule(l("get"), l(""), l("users"), nil), Request{Verb: "impersonate", Resource: "users"}, false},
	{"unicode lookalike", rule(l("g"+string(rune(0x435))+"t"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"verb with slash", rule(l("get/"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
}

const groupRBACTest = "rbac.authorization.k8s.io"

// API group matching: core, named, wildcard and near misses.
var groupCases = []matchCase{
	{"core empty", rule(l("get"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"star group", rule(l("get"), l("*"), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"star group named", rule(l("create"), l("*"), l("deployments"), nil), Request{Verb: "create", APIGroup: "apps", Resource: "deployments"}, true},
	{"apps exact", rule(l("create"), l("apps"), l("deployments"), nil), Request{Verb: "create", APIGroup: "apps", Resource: "deployments"}, true},
	{"batch exact", rule(l("create"), l("batch"), l("jobs"), nil), Request{Verb: "create", APIGroup: "batch", Resource: "jobs"}, true},
	{"rbac exact", rule(l("bind"), l(groupRBACTest), l("clusterroles"), nil), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "clusterroles"}, true},
	{"second group", rule(l("get"), l("apps", ""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"star among groups", rule(l("get"), l("apps", "*"), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"admission exact", rule(l("patch"), l("admissionregistration.k8s.io"), l("mutatingwebhookconfigurations"), nil), Request{Verb: "patch", APIGroup: "admissionregistration.k8s.io", Resource: "mutatingwebhookconfigurations"}, true},
	{"apps not core", rule(l("get"), l("apps"), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"core not apps", rule(l("create"), l(""), l("deployments"), nil), Request{Verb: "create", APIGroup: "apps", Resource: "deployments"}, false},
	{"no groups", rule(l("get"), nil, l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"v1 is not core", rule(l("get"), l("v1"), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"core word", rule(l("get"), l("core"), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"quoted empty", rule(l("get"), l(`""`), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"space group", rule(l("get"), l(" "), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"apps v1", rule(l("create"), l("apps/v1"), l("deployments"), nil), Request{Verb: "create", APIGroup: "apps", Resource: "deployments"}, false},
	{"rbac short", rule(l("bind"), l("rbac"), l("roles"), nil), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "roles"}, false},
	{"rbac upper", rule(l("bind"), l("RBAC.authorization.k8s.io"), l("roles"), nil), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "roles"}, false},
	{"rbac suffix", rule(l("bind"), l("rbac.authorization.k8s.io.evil"), l("roles"), nil), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "roles"}, false},
	{"rbac prefix", rule(l("bind"), l("x.rbac.authorization.k8s.io"), l("roles"), nil), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "roles"}, false},
	{"group glob", rule(l("get"), l("*.k8s.io"), l("roles"), nil), Request{Verb: "get", APIGroup: groupRBACTest, Resource: "roles"}, false},
	{"extensions not apps", rule(l("create"), l("extensions"), l("deployments"), nil), Request{Verb: "create", APIGroup: "apps", Resource: "deployments"}, false},
	{"batch not apps", rule(l("create"), l("batch"), l("deployments"), nil), Request{Verb: "create", APIGroup: "apps", Resource: "deployments"}, false},
	{"apps not batch", rule(l("create"), l("apps"), l("jobs"), nil), Request{Verb: "create", APIGroup: "batch", Resource: "jobs"}, false},
	{"authentication group", rule(l("impersonate"), l("authentication.k8s.io"), l("users"), nil), Request{Verb: "impersonate", Resource: "users"}, false},
	{"admission v1", rule(l("patch"), l("admissionregistration.k8s.io/v1"), l("mutatingwebhookconfigurations"), nil), Request{Verb: "patch", APIGroup: "admissionregistration.k8s.io", Resource: "mutatingwebhookconfigurations"}, false},
	{"double star group", rule(l("get"), l("**"), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"slash group", rule(l("get"), l("/"), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"star space group", rule(l("get"), l("* "), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
}

// Resource and subresource matching.
var resourceCases = []matchCase{
	{"exact", rule(l("get"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"star", rule(l("get"), l(""), l("*"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"star matches subresource", rule(l("create"), l(""), l("*"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, true},
	{"combined exact", rule(l("create"), l(""), l("pods/exec"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, true},
	{"combined attach", rule(l("create"), l(""), l("pods/attach"), nil), Request{Verb: "create", Resource: "pods", Subresource: "attach"}, true},
	{"star slash exec", rule(l("create"), l(""), l("*/exec"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, true},
	{"star slash proxy", rule(l("get"), l(""), l("*/proxy"), nil), Request{Verb: "get", Resource: "nodes", Subresource: "proxy"}, true},
	{"nodes proxy", rule(l("get"), l(""), l("nodes/proxy"), nil), Request{Verb: "get", Resource: "nodes", Subresource: "proxy"}, true},
	{"token subresource", rule(l("create"), l(""), l("serviceaccounts/token"), nil), Request{Verb: "create", Resource: "serviceaccounts", Subresource: "token"}, true},
	{"second resource", rule(l("get"), l(""), l("configmaps", "secrets"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"star among resources", rule(l("get"), l(""), l("pods", "*"), nil), Request{Verb: "get", Resource: "secrets"}, true},
	{"parent does not match sub", rule(l("create"), l(""), l("pods"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"sub does not match parent", rule(l("create"), l(""), l("pods/exec"), nil), Request{Verb: "create", Resource: "pods"}, false},
	{"other sub", rule(l("create"), l(""), l("pods/log"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"attach not exec", rule(l("create"), l(""), l("pods/attach"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"star slash other sub", rule(l("create"), l(""), l("*/attach"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"star slash needs sub", rule(l("get"), l(""), l("*/exec"), nil), Request{Verb: "get", Resource: "exec"}, false},
	{"star slash no top level", rule(l("get"), l(""), l("*/secrets"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"pods star", rule(l("create"), l(""), l("pods/*"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"star slash star", rule(l("create"), l(""), l("*/*"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"singular", rule(l("get"), l(""), l("secret"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"kind name", rule(l("get"), l(""), l("Secret"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"upper", rule(l("get"), l(""), l("SECRETS"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"no resources", rule(l("get"), l(""), nil, nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"empty resource string", rule(l("get"), l(""), l(""), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"trailing slash", rule(l("get"), l(""), l("secrets/"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"leading slash", rule(l("create"), l(""), l("/exec"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"glob prefix", rule(l("get"), l(""), l("sec*"), nil), Request{Verb: "get", Resource: "secrets"}, false},
	{"double slash", rule(l("create"), l(""), l("pods//exec"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"exec prefix", rule(l("create"), l(""), l("pods/execute"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"star slash exec prefix", rule(l("create"), l(""), l("*/exe"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"star slash longer", rule(l("create"), l(""), l("*/xexec"), nil), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"nodes not proxy", rule(l("get"), l(""), l("nodes"), nil), Request{Verb: "get", Resource: "nodes", Subresource: "proxy"}, false},
	{"nodes stats not proxy", rule(l("get"), l(""), l("nodes/stats"), nil), Request{Verb: "get", Resource: "nodes", Subresource: "proxy"}, false},
	{"serviceaccounts not token", rule(l("create"), l(""), l("serviceaccounts"), nil), Request{Verb: "create", Resource: "serviceaccounts", Subresource: "token"}, false},
}

// resourceNames: names allow only named requests.
var nameCases = []matchCase{
	{"no names any", rule(l("get"), l(""), l("secrets"), nil), Request{Verb: "get", Resource: "secrets", Name: "db"}, true},
	{"no names unnamed", rule(l("list"), l(""), l("secrets"), nil), Request{Verb: "list", Resource: "secrets"}, true},
	{"empty names list", rule(l("get"), l(""), l("secrets"), []string{}), Request{Verb: "get", Resource: "secrets", Name: "db"}, true},
	{"named match", rule(l("get"), l(""), l("secrets"), l("db")), Request{Verb: "get", Resource: "secrets", Name: "db"}, true},
	{"second name", rule(l("get"), l(""), l("secrets"), l("a", "db")), Request{Verb: "get", Resource: "secrets", Name: "db"}, true},
	{"named exec", rule(l("create"), l(""), l("pods/exec"), l("api-0")), Request{Verb: "create", Resource: "pods", Subresource: "exec", Name: "api-0"}, true},
	{"named token", rule(l("create"), l(""), l("serviceaccounts/token"), l("ctl")), Request{Verb: "create", Resource: "serviceaccounts", Subresource: "token", Name: "ctl"}, true},
	{"named bind", rule(l("bind"), l(groupRBACTest), l("clusterroles"), l("admin")), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "clusterroles", Name: "admin"}, true},
	{"other name", rule(l("get"), l(""), l("secrets"), l("db")), Request{Verb: "get", Resource: "secrets", Name: "other"}, false},
	{"names need a name", rule(l("get"), l(""), l("secrets"), l("db")), Request{Verb: "get", Resource: "secrets"}, false},
	{"names list unnamed", rule(l("list"), l(""), l("secrets"), l("db")), Request{Verb: "list", Resource: "secrets"}, false},
	{"name case", rule(l("get"), l(""), l("secrets"), l("DB")), Request{Verb: "get", Resource: "secrets", Name: "db"}, false},
	{"name prefix", rule(l("get"), l(""), l("secrets"), l("d")), Request{Verb: "get", Resource: "secrets", Name: "db"}, false},
	{"name star is literal", rule(l("get"), l(""), l("secrets"), l("*")), Request{Verb: "get", Resource: "secrets", Name: "db"}, false},
	{"name glob literal", rule(l("get"), l(""), l("secrets"), l("d*")), Request{Verb: "get", Resource: "secrets", Name: "db"}, false},
	// The Kubernetes authorizer compares the request's name, "" for an
	// unnamed request, with each entry, so an empty entry allows it.
	{"empty name entry", rule(l("list"), l(""), l("secrets"), l("")), Request{Verb: "list", Resource: "secrets"}, true},
	{"empty name entry create", rule(l("create"), l(""), l("pods"), l("x", "")), Request{Verb: "create", Resource: "pods"}, true},
	{"empty name entry named", rule(l("get"), l(""), l("secrets"), l("")), Request{Verb: "get", Resource: "secrets", Name: "db"}, false},
	{"name with space", rule(l("get"), l(""), l("secrets"), l("db ")), Request{Verb: "get", Resource: "secrets", Name: "db"}, false},
	{"name with namespace", rule(l("get"), l(""), l("secrets"), l("prod/db")), Request{Verb: "get", Resource: "secrets", Name: "db"}, false},
	{"named create top-level", rule(l("create"), l(""), l("pods"), l("x")), Request{Verb: "create", Resource: "pods"}, false},
	{"named create deployments", rule(l("create"), l("apps"), l("deployments"), l("api")), Request{Verb: "create", APIGroup: "apps", Resource: "deployments"}, false},
	{"named exec other pod", rule(l("create"), l(""), l("pods/exec"), l("api-0")), Request{Verb: "create", Resource: "pods", Subresource: "exec", Name: "api-1"}, false},
	{"named exec no name", rule(l("create"), l(""), l("pods/exec"), l("api-0")), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, false},
	{"named bind other", rule(l("bind"), l(groupRBACTest), l("clusterroles"), l("view")), Request{Verb: "bind", APIGroup: groupRBACTest, Resource: "clusterroles", Name: "cluster-admin"}, false},
	{"name unicode lookalike", rule(l("get"), l(""), l("secrets"), l("d"+string(rune(0x42c)))), Request{Verb: "get", Resource: "secrets", Name: "db"}, false},
	{"star verb names", rule(l("*"), l(""), l("secrets"), l("db")), Request{Verb: "watch", Resource: "secrets", Name: "db"}, true},
	{"star resource names", rule(l("get"), l(""), l("*"), l("db")), Request{Verb: "get", Resource: "secrets", Name: "db"}, true},
	{"star resource names other", rule(l("get"), l(""), l("*"), l("db")), Request{Verb: "get", Resource: "secrets", Name: "x"}, false},
	{"duplicate names", rule(l("get"), l(""), l("secrets"), l("db", "db")), Request{Verb: "get", Resource: "secrets", Name: "db"}, true},
	{"many names", rule(l("get"), l(""), l("secrets"), l("a", "b", "c", "d", "e", "db")), Request{Verb: "get", Resource: "secrets", Name: "db"}, true},
}

func runMatchCases(t *testing.T, cases []matchCase) {
	t.Helper()
	if len(cases) < 30 {
		t.Fatalf("only %d variants; the gate asks for 30 or more per class", len(cases))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := c.rule
			if got := Allows(&r, c.req); got != c.want {
				t.Fatalf("Allows(%+v, %+v) = %v, want %v", r, c.req, got, c.want)
			}
		})
	}
}

func TestVerbMatching(t *testing.T)     { runMatchCases(t, verbCases) }
func TestGroupMatching(t *testing.T)    { runMatchCases(t, groupCases) }
func TestResourceMatching(t *testing.T) { runMatchCases(t, resourceCases) }
func TestNameMatching(t *testing.T)     { runMatchCases(t, nameCases) }

// AllowedNames must agree with Allows for every case: a named request is
// allowed exactly when AllowedNames is OK and covers the name.
func TestAllowedNamesAgreesWithAllows(t *testing.T) {
	all := slices.Concat(verbCases, groupCases, resourceCases, nameCases)
	for _, c := range all {
		r := c.rule
		q := c.req
		q.Name = ""
		n := AllowedNames(&r, q)
		for _, name := range []string{"", "db", "api-0", "admin", "x", "other", "cluster-admin"} {
			q.Name = name
			// Only real requests: a top-level create has no name, and get,
			// bind, exec and the rest always have one. A list may have
			// either, with a field selector.
			topCreate := q.Verb == "create" && q.Subresource == ""
			if (topCreate && name != "") || (!unnamed(q) && name == "") {
				continue
			}
			want := Allows(&r, q)
			// An unnamed list or watch returns every object, so whoever may
			// send one can read any name.
			if unnamed(q) && !topCreate {
				all := q
				all.Name = ""
				want = want || Allows(&r, all)
			}
			got := n.OK && (n.All || (name != "" && slices.Contains(n.Names, name)))
			if got != want {
				t.Errorf("%s: name %q: AllowedNames %+v says %v, Allows says %v", c.name, name, n, got, want)
			}
		}
	}
}

func TestAllowedNamesEmptyEntries(t *testing.T) {
	cases := []struct {
		names []string
		q     Request
		want  Names
	}{
		{l(""), Request{Verb: "get", Resource: "secrets"}, Names{}},
		{l("", "a"), Request{Verb: "get", Resource: "secrets"}, Names{OK: true, Names: l("a")}},
		{l(""), Request{Verb: "list", Resource: "secrets"}, Names{OK: true, All: true}},
		{l(""), Request{Verb: "watch", Resource: "secrets"}, Names{OK: true, All: true}},
		{l("a"), Request{Verb: "list", Resource: "secrets"}, Names{OK: true, Names: l("a")}},
		{l("a"), Request{Verb: "deletecollection", Resource: "secrets"}, Names{}},
		{l(""), Request{Verb: "create", Resource: "pods"}, Names{OK: true, All: true}},
		{l("a"), Request{Verb: "create", Resource: "pods"}, Names{}},
		{l(""), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, Names{}},
		{l("p"), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, Names{OK: true, Names: l("p")}},
	}
	for i, c := range cases {
		r := rule(l("*"), l("*"), l("*"), c.names)
		got := AllowedNames(&r, c.q)
		if got.OK != c.want.OK || got.All != c.want.All || !slices.Equal(got.Names, c.want.Names) {
			t.Errorf("case %d: got %+v want %+v", i, got, c.want)
		}
	}
}

func TestAllowedNamesSortsAndDedupes(t *testing.T) {
	r := rule(l("get"), l(""), l("secrets"), l("b", "a", "b"))
	n := AllowedNames(&r, Request{Verb: "get", Resource: "secrets"})
	if !n.OK || n.All || !slices.Equal(n.Names, []string{"a", "b"}) {
		t.Fatalf("got %+v", n)
	}
	// The rule's own slice must not change.
	if !slices.Equal(r.ResourceNames, []string{"b", "a", "b"}) {
		t.Fatalf("rule changed: %v", r.ResourceNames)
	}
}

func TestIsFullWildcard(t *testing.T) {
	cases := []struct {
		r    k8s.PolicyRule
		want bool
	}{
		{rule(l("*"), l("*"), l("*"), nil), true},
		{rule(l("get", "*"), l("apps", "*"), l("pods", "*"), nil), true},
		{rule(l("*"), l("*"), l("*"), l("x")), false},
		{rule(l("get"), l("*"), l("*"), nil), false},
		{rule(l("*"), l(""), l("*"), nil), false},
		{rule(l("*"), l("*"), l("secrets"), nil), false},
		{rule(l("*"), l("*"), l("*/exec"), nil), false},
		{k8s.PolicyRule{Verbs: l("*"), NonResourceURLs: l("*")}, false},
		{rule(nil, nil, nil, nil), false},
	}
	for i, c := range cases {
		r := c.r
		if got := IsFullWildcard(&r); got != c.want {
			t.Errorf("case %d %+v: got %v", i, r, got)
		}
	}
}

func TestSelectorMatches(t *testing.T) {
	labels := map[string]string{"a": "1", "b": "2"}
	cases := []struct {
		sel  k8s.LabelSelector
		want bool
	}{
		{k8s.LabelSelector{}, true},
		{k8s.LabelSelector{MatchLabels: map[string]string{"a": "1"}}, true},
		{k8s.LabelSelector{MatchLabels: map[string]string{"a": "1", "b": "2"}}, true},
		{k8s.LabelSelector{MatchLabels: map[string]string{"a": "2"}}, false},
		{k8s.LabelSelector{MatchLabels: map[string]string{"c": ""}}, false},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "a", Operator: "In", Values: l("1", "3")}}}, true},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "a", Operator: "In", Values: l("3")}}}, false},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "z", Operator: "In", Values: l("")}}}, false},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "a", Operator: "NotIn", Values: l("3")}}}, true},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "a", Operator: "NotIn", Values: l("1")}}}, false},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "z", Operator: "NotIn", Values: l("1")}}}, true},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "b", Operator: "Exists"}}}, true},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "z", Operator: "Exists"}}}, false},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "z", Operator: "DoesNotExist"}}}, true},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "a", Operator: "DoesNotExist"}}}, false},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "a", Operator: "in", Values: l("1")}}}, false},
		{k8s.LabelSelector{MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "a", Operator: "Gt", Values: l("0")}}}, false},
		{k8s.LabelSelector{MatchLabels: map[string]string{"a": "1"}, MatchExpressions: []k8s.LabelSelectorRequirement{{Key: "b", Operator: "In", Values: l("9")}}}, false},
	}
	for i, c := range cases {
		if got := selectorMatches(&c.sel, labels); got != c.want {
			t.Errorf("case %d %+v: got %v", i, c.sel, got)
		}
	}
}

func TestSubjectPrincipal(t *testing.T) {
	rb := &k8s.Binding{Kind: k8s.KindRoleBinding, Meta: k8s.Meta{Name: "b", Namespace: "ns1"}}
	crb := &k8s.Binding{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: "b"}}
	cases := []struct {
		b    *k8s.Binding
		s    k8s.Subject
		want string
		err  bool
	}{
		{rb, k8s.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "ns2"}, "sa/ns2/app", false},
		{rb, k8s.Subject{Kind: "ServiceAccount", Name: "app"}, "sa/ns1/app", false},
		{crb, k8s.Subject{Kind: "ServiceAccount", Name: "app"}, "", true},
		{crb, k8s.Subject{Kind: "ServiceAccount", Namespace: "x"}, "", true},
		{crb, k8s.Subject{Kind: "User", Name: "alice"}, "user/alice", false},
		{crb, k8s.Subject{Kind: "User", Name: "system:serviceaccount:ns3:bot"}, "sa/ns3/bot", false},
		{crb, k8s.Subject{Kind: "User", Name: "system:serviceaccount:ns3"}, "user/system:serviceaccount:ns3", false},
		{crb, k8s.Subject{Kind: "User", Name: "system:serviceaccount::bot"}, "user/system:serviceaccount::bot", false},
		{crb, k8s.Subject{Kind: "User", Name: "system:serviceaccount:ns3:"}, "user/system:serviceaccount:ns3:", false},
		{crb, k8s.Subject{Kind: "User", Name: "system:serviceaccount:a:b:c"}, "user/system:serviceaccount:a:b:c", false},
		{crb, k8s.Subject{Kind: "User", Name: "system:serviceaccounts:ns3:bot"}, "user/system:serviceaccounts:ns3:bot", false},
		{crb, k8s.Subject{Kind: "User"}, "", true},
		{crb, k8s.Subject{Kind: "Group", Name: "devs"}, "group/devs", false},
		{crb, k8s.Subject{Kind: "Group"}, "", true},
		{crb, k8s.Subject{Kind: "group", Name: "devs"}, "", true},
		{crb, k8s.Subject{Kind: "", Name: "x"}, "", true},
	}
	for i, c := range cases {
		p, err := subjectPrincipal(c.b, c.s)
		if (err != nil) != c.err {
			t.Errorf("case %d: err %v", i, err)
			continue
		}
		if err == nil && p.ID() != c.want {
			t.Errorf("case %d: got %s want %s", i, p.ID(), c.want)
		}
	}
}

func cr(name string, labels map[string]string, agg []k8s.LabelSelector, rules ...k8s.PolicyRule) k8s.Role {
	r := k8s.Role{Kind: k8s.KindClusterRole, Meta: k8s.Meta{Name: name, Labels: labels}, Rules: rules}
	if agg != nil {
		r.Aggregation = &k8s.AggregationRule{ClusterRoleSelectors: agg}
	}
	return r
}

func TestAggregationTransitiveAndCycle(t *testing.T) {
	sec := rule(l("get"), l(""), l("secrets"), nil)
	pods := rule(l("get"), l(""), l("pods"), nil)
	c := &k8s.Cluster{
		Roles: []k8s.Role{
			cr("top", nil, []k8s.LabelSelector{{MatchLabels: map[string]string{"to": "top"}}}),
			cr("mid", map[string]string{"to": "top"}, []k8s.LabelSelector{{MatchLabels: map[string]string{"to": "mid"}}}, pods),
			cr("leaf", map[string]string{"to": "mid"}, nil, sec),
			cr("a", map[string]string{"loop": "a"}, []k8s.LabelSelector{{MatchLabels: map[string]string{"loop": "b"}}}, pods),
			cr("b", map[string]string{"loop": "b"}, []k8s.LabelSelector{{MatchLabels: map[string]string{"loop": "a"}}}, sec),
			cr("self", map[string]string{"me": "1"}, []k8s.LabelSelector{{MatchLabels: map[string]string{"me": "1"}}}, pods),
			cr("everything", nil, []k8s.LabelSelector{{}}),
		},
		Bindings: []k8s.Binding{
			{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: "t"}, RoleRef: k8s.RoleRef{Kind: k8s.KindClusterRole, Name: "top"}, Subjects: []k8s.Subject{{Kind: "User", Name: "u"}}},
			{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: "a"}, RoleRef: k8s.RoleRef{Kind: k8s.KindClusterRole, Name: "a"}, Subjects: []k8s.Subject{{Kind: "User", Name: "u"}}},
			{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: "s"}, RoleRef: k8s.RoleRef{Kind: k8s.KindClusterRole, Name: "self"}, Subjects: []k8s.Subject{{Kind: "User", Name: "u"}}},
			{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: "e"}, RoleRef: k8s.RoleRef{Kind: k8s.KindClusterRole, Name: "everything"}, Subjects: []k8s.Subject{{Kind: "User", Name: "u"}}},
		},
	}
	idx, err := Resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, g := range idx.Grants {
		for _, r := range g.Rules {
			got[g.Binding.Name] = append(got[g.Binding.Name], fmt.Sprintf("%d:%s:%s", r.Index, r.From.Name, r.Rule.Resources[0]))
		}
	}
	want := map[string][]string{
		"t": {"1:mid:pods", "2:leaf:secrets"},
		"a": {"1:a:pods", "2:b:secrets"},
		"s": {"1:self:pods"},
		// The empty selector matches every other ClusterRole; equal rules are kept once.
		"e": {"1:a:pods", "2:b:secrets"},
	}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("binding %s: got %v want %v", k, got[k], w)
		}
	}
}

func TestAggregationWorkLimit(t *testing.T) {
	c := &k8s.Cluster{}
	for i := 0; i < 8000; i++ {
		c.Roles = append(c.Roles, cr(fmt.Sprintf("r%d", i), map[string]string{"x": "1"}, []k8s.LabelSelector{{}}))
	}
	if _, err := Resolve(c); err != ErrAggregationTooLarge {
		t.Fatalf("got %v, want ErrAggregationTooLarge", err)
	}
}

func TestResolveWarnings(t *testing.T) {
	c := &k8s.Cluster{
		Roles: []k8s.Role{
			{Kind: k8s.KindRole, Meta: k8s.Meta{Name: "r", Namespace: "a"}, Rules: []k8s.PolicyRule{rule(l("get"), l(""), l("secrets"), nil)}},
			{Kind: k8s.KindRole, Meta: k8s.Meta{Name: "r", Namespace: "a"}},
			cr("c", nil, nil),
			cr("c", nil, nil, rule(l("*"), l("*"), l("*"), nil)),
		},
		Bindings: []k8s.Binding{
			{Kind: k8s.KindRoleBinding, Meta: k8s.Meta{Name: "ok", Namespace: "a"}, RoleRef: k8s.RoleRef{Kind: k8s.KindRole, Name: "r"},
				Subjects: []k8s.Subject{{Kind: "User", Name: "u"}, {Kind: "User", Name: "u"}}},
			{Kind: k8s.KindRoleBinding, Meta: k8s.Meta{Name: "missing", Namespace: "b"}, RoleRef: k8s.RoleRef{Kind: k8s.KindRole, Name: "r"}, Subjects: []k8s.Subject{{Kind: "User", Name: "u"}}},
			{Kind: k8s.KindRoleBinding, Meta: k8s.Meta{Name: "missing-cr", Namespace: "b"}, RoleRef: k8s.RoleRef{Kind: k8s.KindClusterRole, Name: "nope"}, Subjects: []k8s.Subject{{Kind: "User", Name: "u"}}},
			{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: "bad-kind"}, RoleRef: k8s.RoleRef{Kind: k8s.KindRole, Name: "r"}, Subjects: []k8s.Subject{{Kind: "User", Name: "u"}}},
			{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: "dup-cr"}, RoleRef: k8s.RoleRef{Kind: k8s.KindClusterRole, Name: "c"}, Subjects: []k8s.Subject{{Kind: "User", Name: "u"}}},
		},
	}
	idx, err := Resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Grants) != 2 {
		t.Fatalf("want 2 grants (duplicate subject kept once), got %d: %+v", len(idx.Grants), idx.Grants)
	}
	// The first copy of a duplicate wins: c has no rules, r has one.
	for _, g := range idx.Grants {
		switch g.Binding.Name {
		case "dup-cr":
			if len(g.Rules) != 0 {
				t.Errorf("duplicate ClusterRole: the second copy was used")
			}
		case "ok":
			if len(g.Rules) != 1 || g.Scope != "a" {
				t.Errorf("grant ok: %+v", g)
			}
		}
	}
	if len(idx.Warnings) != 5 {
		t.Fatalf("want 5 warnings, got %d: %v", len(idx.Warnings), idx.Warnings)
	}
	if idx.Grants[0].Binding.Kind != k8s.KindClusterRoleBinding {
		t.Errorf("ClusterRoleBindings sort first: %+v", idx.Grants[0].Binding)
	}
}

func TestRefAndPrincipalText(t *testing.T) {
	if s := (Ref{Kind: "Role", Namespace: "a", Name: "b"}).String(); s != "Role a/b" {
		t.Error(s)
	}
	if s := (Ref{Kind: "ClusterRole", Name: "b"}).String(); s != "ClusterRole b" {
		t.Error(s)
	}
	if s := (Principal{Kind: PrincipalUser, Name: "u"}).ID(); s != "user/u" {
		t.Error(s)
	}
	if s := (Principal{Kind: PrincipalGroup, Name: "g"}).ID(); s != "group/g" {
		t.Error(s)
	}
}
