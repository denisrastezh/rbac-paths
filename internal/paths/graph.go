package paths

import (
	"errors"
	"sort"
	"strings"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
	"github.com/denisrastezh/rbac-paths/internal/rbac"
)

// Well-known groups every service account or user belongs to
// (https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-subjects).
const (
	GroupAllServiceAccounts = "system:serviceaccounts"
	GroupNSServiceAccounts  = "system:serviceaccounts:"
	GroupAuthenticated      = "system:authenticated"
	GroupUnauthenticated    = "system:unauthenticated"
	UserAnonymous           = "system:anonymous"
)

// Step is one move along a path. Rule is nil for a step that needs no RBAC
// rule, such as group membership or mounting a token in a pod.
type Step struct {
	Technique string    `json:"technique"`
	Text      string    `json:"text"`
	To        string    `json:"to,omitempty"`
	Rule      *StepRule `json:"rule,omitempty"`
	Pod       *rbac.Ref `json:"pod,omitempty"`
}

// StepRule names the binding, the role and the rule that allow a step.
type StepRule struct {
	Binding rbac.Ref `json:"binding"`
	Role    rbac.Ref `json:"role"`
	Index   int      `json:"index"`
	From    rbac.Ref `json:"from"`
	Verbs   []string `json:"verbs"`
	Groups  []string `json:"apiGroups"`
	Res     []string `json:"resources"`
	Names   []string `json:"resourceNames,omitempty"`
}

func newStepRule(g grantRule) *StepRule {
	r := g.Rule
	return &StepRule{
		Binding: g.Binding, Role: g.Role, Index: r.Index, From: r.From,
		Verbs: r.Rule.Verbs, Groups: r.Rule.APIGroups, Res: r.Rule.Resources, Names: r.Rule.ResourceNames,
	}
}

type edge struct {
	to   int
	step Step
}

type terminal struct {
	target Target
	step   Step
}

type node struct {
	id        string
	principal rbac.Principal
	hubNS     string
	hub       bool
}

// Graph holds principals, the namespaces where pods can be run, and the
// documented moves between them.
type Graph struct {
	nodes []node
	index map[string]int
	out   [][]edge
	term  [][]terminal
	// saByNS lists the service account IDs of each namespace.
	saByNS map[string][]string
	// Namespaces lists every namespace seen, sorted.
	Namespaces []string
	Warnings   []string
	edges      int
	full       bool
}

// MaxEdges caps the steps one graph may hold, so hostile input cannot use
// unbounded memory. A large real cluster needs well under a million.
const MaxEdges = 2_000_000

// ErrGraphTooLarge means the graph passed MaxEdges.
var ErrGraphTooLarge = errors.New("the input has more possible steps than the graph limit")

// link adds an edge unless the graph is full.
func (g *Graph) link(from int, e edge) {
	if g.edges >= MaxEdges {
		g.full = true
		return
	}
	g.edges++
	g.out[from] = append(g.out[from], e)
}

func (g *Graph) add(id string, n node) int {
	if i, ok := g.index[id]; ok {
		return i
	}
	n.id = id
	g.index[id] = len(g.nodes)
	g.nodes = append(g.nodes, n)
	g.out = append(g.out, nil)
	g.term = append(g.term, nil)
	return len(g.nodes) - 1
}

func hubID(ns string) string {
	if ns == "" {
		return "pods-in/*"
	}
	return "pods-in/" + ns
}

func saID(ns, name string) string {
	return rbac.Principal{Kind: rbac.PrincipalServiceAccount, Namespace: ns, Name: name}.ID()
}

// MemberGroups lists the well-known groups a principal is in. For a group it
// lists the groups every member of that group is also in: a service account
// group's members are service accounts, and every other group's members
// are authenticated.
func MemberGroups(p rbac.Principal) []string {
	switch p.Kind {
	case rbac.PrincipalServiceAccount:
		return []string{GroupAllServiceAccounts, GroupNSServiceAccounts + p.Namespace, GroupAuthenticated}
	case rbac.PrincipalUser:
		if p.Name == UserAnonymous {
			return []string{GroupUnauthenticated}
		}
		return []string{GroupAuthenticated}
	}
	switch {
	case p.Name == GroupAuthenticated || p.Name == GroupUnauthenticated:
		return nil
	case strings.HasPrefix(p.Name, GroupNSServiceAccounts):
		return []string{GroupAllServiceAccounts, GroupAuthenticated}
	}
	return []string{GroupAuthenticated}
}

// Build turns a cluster and its resolved grants into a graph.
func Build(c *k8s.Cluster, idx *rbac.Index) (*Graph, error) {
	g := &Graph{index: map[string]int{}, saByNS: map[string][]string{}}
	nsSet := map[string]bool{}
	sas := map[string]rbac.Principal{}
	automount := map[string]*bool{}
	addSA := func(ns, name string) {
		nsSet[ns] = true
		id := saID(ns, name)
		if _, ok := sas[id]; !ok {
			sas[id] = rbac.Principal{Kind: rbac.PrincipalServiceAccount, Namespace: ns, Name: name}
		}
	}
	for _, sa := range c.ServiceAccounts {
		addSA(sa.Meta.Namespace, sa.Meta.Name)
		automount[saID(sa.Meta.Namespace, sa.Meta.Name)] = sa.AutomountToken
	}
	for _, p := range c.Pods {
		addSA(p.Meta.Namespace, p.ServiceAccountName)
	}
	for _, r := range c.Roles {
		if r.Meta.Namespace != "" {
			nsSet[r.Meta.Namespace] = true
		}
	}
	for _, b := range c.Bindings {
		if b.Meta.Namespace != "" {
			nsSet[b.Meta.Namespace] = true
		}
	}
	others := map[string]rbac.Principal{}
	for _, gr := range idx.Grants {
		switch gr.Subject.Kind {
		case rbac.PrincipalServiceAccount:
			addSA(gr.Subject.Namespace, gr.Subject.Name)
		default:
			others[gr.Subject.ID()] = gr.Subject
		}
	}
	// Every namespace has a default service account.
	for ns := range nsSet {
		addSA(ns, "default")
	}
	for ns := range nsSet {
		g.Namespaces = append(g.Namespaces, ns)
	}
	sort.Strings(g.Namespaces)

	ids := make([]string, 0, len(sas)+len(others))
	for id := range sas {
		ids = append(ids, id)
	}
	for id := range others {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p, ok := sas[id]
		if !ok {
			p = others[id]
		} else {
			g.saByNS[p.Namespace] = append(g.saByNS[p.Namespace], id)
		}
		g.add(id, node{principal: p})
	}

	// Group membership.
	for _, id := range ids {
		from := g.index[id]
		for _, grp := range MemberGroups(g.nodes[from].principal) {
			to, ok := g.index["group/"+grp]
			if !ok {
				continue
			}
			g.link(from, edge{to: to, step: Step{Technique: SGroupMember, Text: "member of group " + grp, To: "group/" + grp}})
		}
	}

	// Running pods with a mounted token, by namespace, for exec-token.
	type runPod struct {
		name, sa string
	}
	running := map[string][]runPod{}
	for _, p := range c.Pods {
		// Only a running container can be exec'd into. A dump without a
		// phase, or with Unknown, counts as running.
		if p.Phase == "Pending" || p.Phase == "Succeeded" || p.Phase == "Failed" {
			continue
		}
		mounted := p.AutomountToken
		if mounted == nil {
			mounted = automount[saID(p.Meta.Namespace, p.ServiceAccountName)]
		}
		if mounted != nil && !*mounted {
			continue
		}
		running[p.Meta.Namespace] = append(running[p.Meta.Namespace], runPod{p.Meta.Name, p.ServiceAccountName})
	}
	for ns := range running {
		sort.Slice(running[ns], func(i, j int) bool { return running[ns][i].name < running[ns][j].name })
	}

	inScope := func(scope string) []string {
		if scope != "" {
			return []string{scope}
		}
		return g.Namespaces
	}
	// hub is the ability to run pods in one namespace, or in every
	// namespace when ns is empty.
	hub := func(ns string) int {
		id := hubID(ns)
		if i, ok := g.index[id]; ok {
			return i
		}
		i := g.add(id, node{hub: true, hubNS: ns})
		text := "mount any Secret of namespace " + ns
		if ns == "" {
			text = "mount any Secret of any namespace"
		}
		g.term[i] = append(g.term[i], terminal{
			target: Target{Kind: TSecrets, Namespace: ns, Resource: "secrets"},
			step:   Step{Technique: SMountSecrets, Text: text},
		})
		for _, n := range inScope(ns) {
			for _, sa := range g.saByNS[n] {
				g.link(i, edge{to: g.index[sa], step: Step{Technique: SMountToken, Text: "mount the token of " + sa, To: sa}})
			}
		}
		return i
	}

	hitCache := map[string][]hit{}
	for gi := range idx.Grants {
		gr := &idx.Grants[gi]
		// Every subject of one binding gets the same hits. The role is part
		// of the key, because a dump joined from several files can repeat a
		// binding name with another roleRef.
		key := gr.Binding.String() + "|" + gr.Role.String()
		hits, ok := hitCache[key]
		if !ok {
			hits = mergeWorkload(grantHits(gr))
			hitCache[key] = hits
		}
		from := g.index[gr.Subject.ID()]
		for _, h := range hits {
			gref := h.Rule
			sr := newStepRule(gref)
			switch h.Technique {
			case SWorkloadCreate:
				where := "in namespace " + h.Namespace
				if h.Namespace == "" {
					where = "in every namespace"
				}
				g.link(from, edge{to: hub(h.Namespace), step: Step{
					Technique: SWorkloadCreate, Text: "create " + h.Resource + " " + where, To: hubID(h.Namespace), Rule: sr,
				}})
			case STokenRequest:
				for _, ns := range inScope(h.Namespace) {
					for _, sa := range tokenTargets(g, ns, h.Names) {
						g.link(from, edge{to: g.index[sa], step: Step{
							Technique: STokenRequest, Text: "request a token for " + sa, To: sa, Rule: sr,
						}})
					}
				}
			default:
				t := Target{Kind: h.Technique, Namespace: h.Namespace, Resource: h.Resource, Names: h.Names}
				if t.Kind == TClusterAdmin {
					t.Resource = ""
				}
				g.term[from] = append(g.term[from], terminal{target: t, step: Step{Technique: h.Technique, Text: t.Text(), Rule: sr}})
				if h.Technique == TPodsExec && h.Resource == "pods/exec" {
					seen := map[string]bool{}
					named := map[string]bool{}
					for _, n := range h.Names {
						named[n] = true
					}
					for _, ns := range inScope(h.Namespace) {
						if g.full {
							break
						}
						for _, p := range running[ns] {
							if h.Names != nil && !named[p.name] {
								continue
							}
							sa := saID(ns, p.sa)
							if seen[sa] {
								continue
							}
							seen[sa] = true
							pod := rbac.Ref{Kind: k8s.KindPod, Namespace: ns, Name: p.name}
							g.link(from, edge{to: g.index[sa], step: Step{
								Technique: SExecToken, Text: "exec into pod " + ns + "/" + p.name + " and read the token of " + sa, To: sa, Rule: sr, Pod: &pod,
							}})
						}
					}
				}
			}
		}
	}
	if g.full {
		return nil, ErrGraphTooLarge
	}
	return g, nil
}

// tokenTargets lists the service accounts of a namespace that a token
// request may name: all of them, or only the named ones that exist.
func tokenTargets(g *Graph, ns string, names []string) []string {
	if names == nil {
		return g.saByNS[ns]
	}
	var out []string
	for _, n := range names {
		if _, ok := g.index[saID(ns, n)]; ok {
			out = append(out, saID(ns, n))
		}
	}
	return out
}
