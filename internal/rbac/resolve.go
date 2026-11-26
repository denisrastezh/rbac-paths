package rbac

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
)

// Principal kinds.
const (
	PrincipalServiceAccount = "ServiceAccount"
	PrincipalUser           = "User"
	PrincipalGroup          = "Group"
)

// Principal is a service account, a user or a group.
type Principal struct {
	Kind      string
	Namespace string
	Name      string
}

// ID is the principal's stable text form: sa/<ns>/<name>, user/<name> or group/<name>.
func (p Principal) ID() string {
	switch p.Kind {
	case PrincipalServiceAccount:
		return "sa/" + p.Namespace + "/" + p.Name
	case PrincipalUser:
		return "user/" + p.Name
	default:
		return "group/" + p.Name
	}
}

// Ref names a Kubernetes object.
type Ref struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

func (r Ref) String() string {
	if r.Namespace == "" {
		return r.Kind + " " + r.Name
	}
	return r.Kind + " " + r.Namespace + "/" + r.Name
}

// RuleRef is one effective rule of a role, numbered from 1, with the role
// it came from. From differs from the bound role when the rule was
// aggregated from another ClusterRole.
type RuleRef struct {
	Index int
	Rule  k8s.PolicyRule
	From  Ref
}

// Grant is one subject of one binding: the subject holds every rule of the
// bound role in Scope, a namespace, or the whole cluster when Scope is empty.
type Grant struct {
	Subject Principal
	Binding Ref
	Role    Ref
	Scope   string
	Rules   []RuleRef
}

// Index is the resolved RBAC state of one cluster.
type Index struct {
	Grants   []Grant
	Warnings []string
}

const saUserPrefix = "system:serviceaccount:"

// MaxAggregationWork caps the selector checks and rule copies that
// ClusterRole aggregation may do. Real clusters need well under a million.
const MaxAggregationWork = 50_000_000

// ErrAggregationTooLarge means aggregation passed MaxAggregationWork.
var ErrAggregationTooLarge = errors.New("too many aggregated ClusterRoles to resolve within the work limit")

// subjectPrincipal maps a binding subject to the principal it names. A User
// named system:serviceaccount:<ns>:<name> is that service account, because
// that is the service account's user name. A ServiceAccount subject without
// a namespace in a RoleBinding means the binding's namespace.
func subjectPrincipal(b *k8s.Binding, s k8s.Subject) (Principal, error) {
	switch s.Kind {
	case k8s.SubjectServiceAccount:
		ns := s.Namespace
		if ns == "" && b.Kind == k8s.KindRoleBinding {
			ns = b.Meta.Namespace
		}
		if ns == "" || s.Name == "" {
			return Principal{}, fmt.Errorf("a ServiceAccount subject needs a name and a namespace")
		}
		return Principal{Kind: PrincipalServiceAccount, Namespace: ns, Name: s.Name}, nil
	case k8s.SubjectUser:
		if s.Name == "" {
			return Principal{}, fmt.Errorf("a User subject has no name")
		}
		if rest, ok := strings.CutPrefix(s.Name, saUserPrefix); ok {
			if ns, name, ok := strings.Cut(rest, ":"); ok && ns != "" && name != "" && !strings.Contains(name, ":") {
				return Principal{Kind: PrincipalServiceAccount, Namespace: ns, Name: name}, nil
			}
		}
		return Principal{Kind: PrincipalUser, Name: s.Name}, nil
	case k8s.SubjectGroup:
		if s.Name == "" {
			return Principal{}, fmt.Errorf("a Group subject has no name")
		}
		return Principal{Kind: PrincipalGroup, Name: s.Name}, nil
	default:
		return Principal{}, fmt.Errorf("unknown subject kind %q", s.Kind)
	}
}

// selectorMatches reports whether a label selector matches the labels. An
// empty selector matches everything. An unknown operator matches nothing.
func selectorMatches(sel *k8s.LabelSelector, labels map[string]string) bool {
	for k, v := range sel.MatchLabels {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	for _, e := range sel.MatchExpressions {
		got, ok := labels[e.Key]
		switch e.Operator {
		case "In":
			if !ok || !slices.Contains(e.Values, got) {
				return false
			}
		case "NotIn":
			if ok && slices.Contains(e.Values, got) {
				return false
			}
		case "Exists":
			if !ok {
				return false
			}
		case "DoesNotExist":
			if ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func ruleKey(r *k8s.PolicyRule) string {
	part := func(s []string) string { return strings.Join(s, "\x00") }
	return part(r.Verbs) + "\x01" + part(r.APIGroups) + "\x01" + part(r.Resources) + "\x01" + part(r.ResourceNames) + "\x01" + part(r.NonResourceURLs)
}

// aggregate returns the effective rules of every ClusterRole by name. An
// aggregated ClusterRole holds its own rules plus the rules of every other
// ClusterRole its selectors match, transitively, as the aggregation
// controller keeps it
// (https://kubernetes.io/docs/reference/access-authn-authz/rbac/#aggregated-clusterroles).
// Cycles are safe: each role is visited once per aggregated role. The work
// is capped by MaxAggregationWork, so hostile input cannot make it run for
// hours.
func aggregate(roles map[string]*k8s.Role, names []string) (map[string][]RuleRef, error) {
	work := 0
	spend := func(n int) error {
		work += n
		if work > MaxAggregationWork {
			return ErrAggregationTooLarge
		}
		return nil
	}
	children := map[string][]string{}
	for _, name := range names {
		r := roles[name]
		if r.Aggregation == nil {
			continue
		}
		if err := spend(len(names) * (1 + len(r.Aggregation.ClusterRoleSelectors))); err != nil {
			return nil, err
		}
		for _, other := range names {
			if other == name {
				continue
			}
			for i := range r.Aggregation.ClusterRoleSelectors {
				if selectorMatches(&r.Aggregation.ClusterRoleSelectors[i], roles[other].Meta.Labels) {
					children[name] = append(children[name], other)
					break
				}
			}
		}
	}
	out := map[string][]RuleRef{}
	for _, name := range names {
		if roles[name].Aggregation == nil {
			own := roles[name].Rules
			refs := make([]RuleRef, len(own))
			for i, rule := range own {
				refs[i] = RuleRef{Index: i + 1, Rule: rule, From: Ref{Kind: k8s.KindClusterRole, Name: name}}
			}
			out[name] = refs
			continue
		}
		seenRole := map[string]bool{name: true}
		seenRule := map[string]bool{}
		var rules []RuleRef
		queue := []string{name}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if err := spend(1 + len(roles[cur].Rules)); err != nil {
				return nil, err
			}
			for _, rule := range roles[cur].Rules {
				k := ruleKey(&rule)
				if seenRule[k] {
					continue
				}
				seenRule[k] = true
				rules = append(rules, RuleRef{Index: len(rules) + 1, Rule: rule, From: Ref{Kind: k8s.KindClusterRole, Name: cur}})
			}
			for _, c := range children[cur] {
				if !seenRole[c] {
					seenRole[c] = true
					queue = append(queue, c)
				}
			}
		}
		out[name] = rules
	}
	return out, nil
}

// Resolve turns roles and bindings into grants.
func Resolve(c *k8s.Cluster) (*Index, error) {
	idx := &Index{}
	warn := func(format string, args ...any) {
		if len(idx.Warnings) < 100 {
			idx.Warnings = append(idx.Warnings, fmt.Sprintf(format, args...))
		}
	}
	clusterRoles := map[string]*k8s.Role{}
	var crNames []string
	roles := map[string][]RuleRef{}
	for i := range c.Roles {
		r := &c.Roles[i]
		if r.Kind == k8s.KindClusterRole {
			if _, dup := clusterRoles[r.Meta.Name]; dup {
				warn("ClusterRole %s appears twice; the first copy is used", r.Meta.Name)
				continue
			}
			clusterRoles[r.Meta.Name] = r
			crNames = append(crNames, r.Meta.Name)
			continue
		}
		key := r.Meta.Namespace + "/" + r.Meta.Name
		if _, dup := roles[key]; dup {
			warn("Role %s appears twice; the first copy is used", key)
			continue
		}
		refs := make([]RuleRef, len(r.Rules))
		for j, rule := range r.Rules {
			refs[j] = RuleRef{Index: j + 1, Rule: rule, From: Ref{Kind: k8s.KindRole, Namespace: r.Meta.Namespace, Name: r.Meta.Name}}
		}
		roles[key] = refs
	}
	sort.Strings(crNames)
	crRules, err := aggregate(clusterRoles, crNames)
	if err != nil {
		return nil, err
	}

	bindings := slices.Clone(c.Bindings)
	sort.SliceStable(bindings, func(i, j int) bool {
		a, b := bindings[i], bindings[j]
		if a.Kind != b.Kind {
			return a.Kind == k8s.KindClusterRoleBinding
		}
		if a.Meta.Namespace != b.Meta.Namespace {
			return a.Meta.Namespace < b.Meta.Namespace
		}
		return a.Meta.Name < b.Meta.Name
	})
	for i := range bindings {
		b := &bindings[i]
		bref := Ref{Kind: b.Kind, Namespace: b.Meta.Namespace, Name: b.Meta.Name}
		scope := b.Meta.Namespace
		var rules []RuleRef
		var rref Ref
		switch {
		case b.RoleRef.Kind == k8s.KindClusterRole:
			rref = Ref{Kind: k8s.KindClusterRole, Name: b.RoleRef.Name}
			r, ok := crRules[b.RoleRef.Name]
			if !ok {
				warn("%s refers to ClusterRole %s, which is not in the input; it grants nothing here", bref, b.RoleRef.Name)
				continue
			}
			rules = r
		case b.RoleRef.Kind == k8s.KindRole && b.Kind == k8s.KindRoleBinding:
			rref = Ref{Kind: k8s.KindRole, Namespace: b.Meta.Namespace, Name: b.RoleRef.Name}
			r, ok := roles[b.Meta.Namespace+"/"+b.RoleRef.Name]
			if !ok {
				warn("%s refers to Role %s/%s, which is not in the input; it grants nothing here", bref, b.Meta.Namespace, b.RoleRef.Name)
				continue
			}
			rules = r
		default:
			warn("%s has an invalid roleRef kind %q; skipped", bref, b.RoleRef.Kind)
			continue
		}
		seen := map[Principal]bool{}
		for _, s := range b.Subjects {
			p, err := subjectPrincipal(b, s)
			if err != nil {
				warn("%s: %v; subject skipped", bref, err)
				continue
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			idx.Grants = append(idx.Grants, Grant{Subject: p, Binding: bref, Role: rref, Scope: scope, Rules: rules})
		}
	}
	return idx, nil
}
