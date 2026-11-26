package paths

import (
	"slices"
	"strings"

	"github.com/denisrastezh/rbac-paths/internal/rbac"
)

// Target is what a path reaches. Namespace is empty for the whole cluster
// or a cluster-scoped resource. Names is nil for every name.
type Target struct {
	Kind      string   `json:"kind"`
	Namespace string   `json:"namespace,omitempty"`
	Resource  string   `json:"resource,omitempty"`
	Names     []string `json:"names,omitempty"`
}

// Key is a stable identity for the target.
func (t Target) Key() string {
	return t.Kind + "|" + t.Namespace + "|" + t.Resource + "|" + strings.Join(t.Names, ",")
}

// Implies reports whether reaching t also reaches u: cluster-admin implies
// everything, a cluster-wide target implies the same target in a namespace,
// and every name implies some names.
func (t Target) Implies(u Target) bool {
	if t.Kind == TClusterAdmin {
		return true
	}
	return t.impliesSameKind(u)
}

// ImpliesKind reports whether t implies some target of the given kind. It is
// Implies at the level of kinds: cluster-admin implies every kind, and any
// other target only its own. A finding dropped by dominance is always
// implied by a kept one, so a --fail-on gate that uses ImpliesKind sees it.
func (t Target) ImpliesKind(kind string) bool {
	return t.Kind == TClusterAdmin || t.Kind == kind
}

func (t Target) impliesSameKind(u Target) bool {
	if t.Kind != u.Kind || t.Resource != u.Resource {
		return false
	}
	if t.Namespace != "" && t.Namespace != u.Namespace {
		return false
	}
	if t.Names == nil {
		return true
	}
	if u.Names == nil {
		return false
	}
	for _, n := range u.Names {
		if !slices.Contains(t.Names, n) {
			return false
		}
	}
	return true
}

// grantRule is one rule of one grant, cited by a step.
type grantRule struct {
	Binding rbac.Ref
	Role    rbac.Ref
	Rule    rbac.RuleRef
}

// hit is one thing a grant allows: a target, or a step to other nodes.
type hit struct {
	Technique string
	Namespace string
	Resource  string
	Names     []string
	Rule      grantRule
}

const (
	groupCore      = ""
	groupApps      = "apps"
	groupBatch     = "batch"
	groupRBAC      = "rbac.authorization.k8s.io"
	groupAdmission = "admissionregistration.k8s.io"
)

// res is one resource a check looks for.
type res struct {
	group, resource, sub string
	// cluster is set for a cluster-scoped resource, which only a
	// ClusterRoleBinding can grant.
	cluster bool
}

func (r res) String() string {
	if r.sub != "" {
		return r.resource + "/" + r.sub
	}
	return r.resource
}

type check struct {
	technique string
	verbs     []string
	resources []res
}

var checks = []check{
	{TSecrets, []string{"get", "list", "watch"}, []res{{groupCore, "secrets", "", false}}},
	{TPodsExec, []string{"create"}, []res{{groupCore, "pods", "exec", false}, {groupCore, "pods", "attach", false}}},
	// bind on clusterroles also works through a RoleBinding: it lets the
	// subject bind those ClusterRoles in the RoleBinding's namespace.
	{TBind, []string{"bind"}, []res{{groupRBAC, "roles", "", false}, {groupRBAC, "clusterroles", "", false}}},
	{TEscalate, []string{"escalate"}, []res{{groupRBAC, "roles", "", false}, {groupRBAC, "clusterroles", "", true}}},
	{TImpersonate, []string{"impersonate"}, []res{{groupCore, "users", "", true}, {groupCore, "groups", "", true}, {groupCore, "serviceaccounts", "", false}}},
	{TNodesProxy, []string{"get", "create"}, []res{{groupCore, "nodes", "proxy", true}}},
	{TRBACWrite, []string{"create", "update", "patch"}, []res{{groupRBAC, "roles", "", false}, {groupRBAC, "rolebindings", "", false}, {groupRBAC, "clusterroles", "", true}, {groupRBAC, "clusterrolebindings", "", true}}},
	{TWebhookWrite, []string{"create", "update", "patch"}, []res{{groupAdmission, "mutatingwebhookconfigurations", "", true}, {groupAdmission, "validatingwebhookconfigurations", "", true}}},
	{SWorkloadCreate, []string{"create"}, []res{
		{groupCore, "pods", "", false}, {groupCore, "replicationcontrollers", "", false},
		{groupApps, "deployments", "", false}, {groupApps, "replicasets", "", false}, {groupApps, "statefulsets", "", false}, {groupApps, "daemonsets", "", false},
		{groupBatch, "jobs", "", false}, {groupBatch, "cronjobs", "", false},
	}},
	{STokenRequest, []string{"create"}, []res{{groupCore, "serviceaccounts", "token", false}}},
}

// grantHits lists what one grant allows. For each check and resource it
// cites the first rule that allows every name, or else the first rule that
// allows some names, with the union of their names.
func grantHits(g *rbac.Grant) []hit {
	var out []hit
	if g.Scope == "" {
		for _, r := range g.Rules {
			if rbac.IsFullWildcard(&r.Rule) {
				out = append(out, hit{Technique: TClusterAdmin, Rule: grantRule{g.Binding, g.Role, r}})
				break
			}
		}
	}
	for _, c := range checks {
		for _, rs := range c.resources {
			if rs.cluster && g.Scope != "" {
				continue
			}
			var all *rbac.RuleRef
			var some *rbac.RuleRef
			var names []string
			for i := range g.Rules {
				r := &g.Rules[i]
				for _, verb := range c.verbs {
					n := rbac.AllowedNames(&r.Rule, rbac.Request{Verb: verb, APIGroup: rs.group, Resource: rs.resource, Subresource: rs.sub})
					if !n.OK {
						continue
					}
					if n.All {
						if all == nil {
							all = r
						}
					} else {
						if some == nil {
							some = r
						}
						names = append(names, n.Names...)
					}
				}
				if all != nil {
					break
				}
			}
			h := hit{Technique: c.technique, Namespace: g.Scope, Resource: rs.String()}
			switch {
			case all != nil:
				h.Rule = grantRule{g.Binding, g.Role, *all}
			case some != nil:
				slices.Sort(names)
				h.Names = slices.Compact(names)
				h.Rule = grantRule{g.Binding, g.Role, *some}
			default:
				continue
			}
			out = append(out, h)
		}
	}
	return out
}

// mergeWorkload keeps one workload-create hit per grant: the first resource
// that allows it. Every workload kind gives the same power.
func mergeWorkload(hits []hit) []hit {
	out := hits[:0:0]
	seen := false
	for _, h := range hits {
		if h.Technique == SWorkloadCreate {
			if seen {
				continue
			}
			seen = true
		}
		out = append(out, h)
	}
	return out
}

// Text is a short human description of the target.
func (t Target) Text() string {
	where := "in every namespace"
	if t.Namespace != "" {
		where = "in namespace " + t.Namespace
	}
	names := ""
	if t.Names != nil {
		names = " named " + strings.Join(t.Names, ", ")
	}
	switch t.Kind {
	case TClusterAdmin:
		return "cluster-admin"
	case TSecrets:
		return "read Secrets" + names + " " + where
	case TPodsExec:
		verb := "exec into"
		if t.Resource == "pods/attach" {
			verb = "attach to"
		}
		return verb + " pods" + names + " " + where
	case TBind:
		return "bind " + t.Resource + names + " " + where
	case TEscalate:
		return "escalate " + t.Resource + names + " " + where
	case TImpersonate:
		if t.Resource == "serviceaccounts" {
			return "impersonate service accounts" + names + " " + where
		}
		return "impersonate " + t.Resource + names
	case TNodesProxy:
		if t.Names != nil {
			return "kubelet API of nodes" + names
		}
		return "kubelet API of every node"
	case TRBACWrite:
		if t.Resource == "clusterroles" || t.Resource == "clusterrolebindings" {
			return "write " + t.Resource + names
		}
		return "write " + t.Resource + names + " " + where
	case TWebhookWrite:
		return "write " + t.Resource + names
	}
	return t.Kind
}
