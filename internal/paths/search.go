package paths

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/denisrastezh/rbac-paths/internal/rbac"
)

// Options tune a search.
type Options struct {
	// MaxPaths is the number of equally short paths shown per finding.
	MaxPaths int
	// MaxFindings stops the search once this many findings exist.
	MaxFindings int
	// Subjects limits the search to these subject IDs and the groups they
	// are in. Empty means all.
	Subjects []string
}

// DefaultOptions are the CLI defaults.
var DefaultOptions = Options{MaxPaths: 3, MaxFindings: 10_000}

// Subject is the start of a path.
type Subject struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// Members describes a group's members. Only groups have it.
	Members *Members `json:"members,omitempty"`
}

// Members are the known members of a group.
type Members struct {
	Note string   `json:"note"`
	IDs  []string `json:"ids,omitempty"`
	More int      `json:"more,omitempty"`
}

// Finding is one subject that reaches one target, with its shortest paths.
type Finding struct {
	Subject Subject  `json:"subject"`
	Target  Target   `json:"target"`
	Text    string   `json:"text"`
	Length  int      `json:"length"`
	Paths   [][]Step `json:"paths"`
	// MorePaths is set when more paths of the same length exist than are shown.
	MorePaths bool `json:"morePaths"`
}

// Result is the outcome of a search.
type Result struct {
	Findings []Finding
	// Truncated is set when MaxFindings stopped the search and at least
	// one more finding exists.
	Truncated bool
	// Groups lists, sorted, the groups that were searched because a
	// subject in Options.Subjects is a member. A path whose first step is
	// group membership is printed under the group, so these findings
	// belong to the named subjects too.
	Groups []string
	// Unmatched describes each subject in Options.Subjects that is not in
	// the graph.
	Unmatched []SubjectNote
}

// SubjectNote describes a --subject that is not in the graph.
type SubjectNote struct {
	// ID is the subject as given.
	ID string
	// Canonical is its canonical ID, such as sa/<ns>/<name>.
	Canonical string
	// Unreadable is set when the ID is not sa/<ns>/<name>, user/<name> or
	// group/<name>.
	Unreadable bool
	// Groups lists the groups it is in that are in the graph and were
	// searched instead.
	Groups []string
}

// Searchable reports whether anything was searched for the subject.
func (n SubjectNote) Searchable() bool { return !n.Unreadable && len(n.Groups) > 0 }

type parent struct {
	from int
	edge int
}

type end struct {
	v  int
	ti int
}

type candidate struct {
	target Target
	length int
	ends   []end
}

const maxMembersShown = 10

func (g *Graph) subject(i int) Subject {
	p := g.nodes[i].principal
	s := Subject{ID: g.nodes[i].id, Kind: p.Kind, Namespace: p.Namespace, Name: p.Name}
	if p.Kind != rbac.PrincipalGroup {
		return s
	}
	m := &Members{}
	switch {
	case p.Name == GroupAuthenticated:
		m.Note = "every authenticated user and service account"
	case p.Name == GroupUnauthenticated:
		m.Note = "every anonymous request"
	case p.Name == GroupAllServiceAccounts:
		m.Note = "every service account in the cluster"
	case strings.HasPrefix(p.Name, GroupNSServiceAccounts):
		ns := strings.TrimPrefix(p.Name, GroupNSServiceAccounts)
		m.Note = "every service account in namespace " + ns
		ids := g.saByNS[ns]
		if len(ids) > maxMembersShown {
			m.More = len(ids) - maxMembersShown
			ids = ids[:maxMembersShown]
		}
		m.IDs = append([]string(nil), ids...)
	default:
		m.Note = "members come from the identity provider and are not in the input"
	}
	s.Members = m
	return s
}

// Search finds, for every subject, the shortest paths to every target.
//
// Paths are minimal: a path is printed only at the shortest length for its
// subject and target, so no printed path contains a shorter path from the
// same subject to the same target. A target is also dropped when another
// target that implies it, such as cluster-admin, is reached in as few
// steps, so no printed path passes a node that already holds a stronger
// target. A path whose first step is group membership is printed under the
// group, not under each member. When Options.Subjects is set, the groups
// those subjects are in are searched too and listed in Result.Groups, so a
// path through a group is never left out.
func Search(ctx context.Context, g *Graph, opt Options) (*Result, error) {
	if opt.MaxPaths <= 0 {
		opt.MaxPaths = DefaultOptions.MaxPaths
	}
	if opt.MaxFindings <= 0 {
		opt.MaxFindings = DefaultOptions.MaxFindings
	}
	only, groups, notes := g.expandSubjects(opt.Subjects)
	n := len(g.nodes)
	dist := make([]int32, n)
	direct := make([]bool, n)
	parents := make([][]parent, n)
	for i := range dist {
		dist[i] = -1
	}
	res := &Result{Groups: groups, Unmatched: notes}
	var queue []int
	steps := 0
	for s := 0; s < n; s++ {
		if g.nodes[s].hub || (len(opt.Subjects) > 0 && !only[g.nodes[s].id]) || !startsAnything(g, s) {
			continue
		}
		if err := expired(ctx); err != nil {
			return nil, err
		}
		queue = append(queue[:0], s)
		dist[s] = 0
		direct[s] = true
		for qi := 0; qi < len(queue); qi++ {
			if steps++; steps&4095 == 0 {
				if err := expired(ctx); err != nil {
					return nil, err
				}
			}
			u := queue[qi]
			for ei, e := range g.out[u] {
				member := u == s && e.step.Technique == SGroupMember
				if dist[e.to] == -1 {
					dist[e.to] = dist[u] + 1
					queue = append(queue, e.to)
				}
				if dist[e.to] == dist[u]+1 {
					parents[e.to] = append(parents[e.to], parent{u, ei})
					if direct[u] && !member {
						direct[e.to] = true
					}
				}
			}
		}

		best := map[string]*candidate{}
		var order []string
		for _, v := range queue {
			for ti, t := range g.term[v] {
				l := int(dist[v]) + 1
				k := t.target.Key()
				c, ok := best[k]
				if !ok {
					c = &candidate{target: t.target, length: l}
					best[k] = c
					order = append(order, k)
				}
				if l < c.length {
					c.length, c.ends = l, nil
				}
				if l == c.length && direct[v] {
					c.ends = append(c.ends, end{v, ti})
				}
			}
		}
		// A target is printed when a direct path reaches it at its shortest
		// length, and no target that implies it is reached in as few
		// steps by any path, including one through a group, which the
		// group's own findings then show.
		all := make([]*candidate, 0, len(order))
		for _, k := range order {
			all = append(all, best[k])
		}
		for _, c := range all {
			if len(c.ends) == 0 || dominated(c, all) {
				continue
			}
			// Truncated means a finding past the limit exists, not that
			// the limit was reached exactly.
			if len(res.Findings) >= opt.MaxFindings {
				res.Truncated = true
				break
			}
			f := Finding{Subject: g.subject(s), Target: c.target, Text: c.target.Text(), Length: c.length}
			f.Paths, f.MorePaths = g.enumerate(s, c, opt.MaxPaths, parents, direct)
			res.Findings = append(res.Findings, f)
		}

		for _, v := range queue {
			dist[v] = -1
			direct[v] = false
			parents[v] = parents[v][:0]
		}
		if res.Truncated {
			break
		}
	}
	sortFindings(res.Findings)
	return res, nil
}

// expandSubjects returns the subject IDs to search: the named ones, each
// in its canonical form, and every group they are in, directly or through
// another group. A named subject that is not in the graph still has its
// well-known groups. It also returns the added groups, sorted, and notes on
// named subjects that are not in the graph.
func (g *Graph) expandSubjects(ids []string) (map[string]bool, []string, []SubjectNote) {
	only := map[string]bool{}
	named := map[string]bool{}
	var notes []SubjectNote
	var queue []int
	visit := func(id string) {
		if only[id] {
			return
		}
		only[id] = true
		if i, ok := g.index[id]; ok {
			queue = append(queue, i)
		}
	}
	for _, raw := range ids {
		p, ok := parseSubject(raw)
		if !ok {
			notes = append(notes, SubjectNote{ID: raw, Unreadable: true})
			continue
		}
		// user/system:serviceaccount:<ns>:<name> is stored as sa/<ns>/<name>.
		id := p.ID()
		named[id] = true
		visit(id)
		if _, ok := g.index[id]; ok {
			continue
		}
		var present []string
		for _, grp := range MemberGroups(p) {
			if _, ok := g.index["group/"+grp]; ok {
				visit("group/" + grp)
				present = append(present, "group/"+grp)
			}
		}
		notes = append(notes, SubjectNote{ID: raw, Canonical: id, Groups: present})
	}
	for qi := 0; qi < len(queue); qi++ {
		for _, e := range g.out[queue[qi]] {
			if e.step.Technique == SGroupMember {
				visit(g.nodes[e.to].id)
			}
		}
	}
	var groups []string
	for id := range only {
		if !named[id] {
			groups = append(groups, id)
		}
	}
	sort.Strings(groups)
	return only, groups, notes
}

// parseSubject reads a subject ID such as sa/ns/name, user/name or
// group/name.
func parseSubject(id string) (rbac.Principal, bool) {
	kind, rest, ok := strings.Cut(id, "/")
	if !ok || rest == "" {
		return rbac.Principal{}, false
	}
	switch kind {
	case "sa":
		ns, name, ok := strings.Cut(rest, "/")
		if !ok || ns == "" || name == "" {
			return rbac.Principal{}, false
		}
		return rbac.Principal{Kind: rbac.PrincipalServiceAccount, Namespace: ns, Name: name}, true
	case "user":
		// A user named system:serviceaccount:<ns>:<name> is that service
		// account, as in a binding subject.
		if sa, ok := strings.CutPrefix(rest, "system:serviceaccount:"); ok {
			if ns, name, ok := strings.Cut(sa, ":"); ok && ns != "" && name != "" && !strings.Contains(name, ":") {
				return rbac.Principal{Kind: rbac.PrincipalServiceAccount, Namespace: ns, Name: name}, true
			}
		}
		return rbac.Principal{Kind: rbac.PrincipalUser, Name: rest}, true
	case "group":
		return rbac.Principal{Kind: rbac.PrincipalGroup, Name: rest}, true
	}
	return rbac.Principal{}, false
}

// expired reports a cancelled context, or a deadline that has passed even
// if its timer has not fired yet.
func expired(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return context.DeadlineExceeded
	}
	return nil
}

// startsAnything reports whether a subject has a step or a target of its own
// other than group membership. A subject with none can only reach targets
// through a group, and those paths are printed under the group.
func startsAnything(g *Graph, s int) bool {
	if len(g.term[s]) > 0 {
		return true
	}
	for _, e := range g.out[s] {
		if e.step.Technique != SGroupMember {
			return true
		}
	}
	return false
}

func dominated(c *candidate, all []*candidate) bool {
	for _, o := range all {
		if o != c && o.length <= c.length && o.target.Implies(c.target) && o.target.Key() != c.target.Key() {
			return true
		}
	}
	return false
}

// enumerate returns up to limit shortest paths for a candidate, and whether
// more exist. It walks parents back to the start and uses only parents that
// keep the path free of a first group-membership step.
func (g *Graph) enumerate(s int, c *candidate, limit int, parents [][]parent, direct []bool) ([][]Step, bool) {
	var out [][]Step
	more := false
	var rev []Step
	var walk func(v int) bool
	walk = func(v int) bool {
		if v == s {
			if len(out) == limit {
				more = true
				return false
			}
			p := make([]Step, len(rev))
			for i := range rev {
				p[i] = rev[len(rev)-1-i]
			}
			out = append(out, p)
			return true
		}
		for _, pa := range parents[v] {
			if !direct[pa.from] {
				continue
			}
			e := g.out[pa.from][pa.edge]
			if pa.from == s && e.step.Technique == SGroupMember {
				continue
			}
			rev = append(rev, e.step)
			ok := walk(pa.from)
			rev = rev[:len(rev)-1]
			if !ok {
				return false
			}
		}
		return true
	}
	for _, e := range c.ends {
		rev = append(rev[:0], g.term[e.v][e.ti].step)
		if !walk(e.v) {
			break
		}
	}
	return out, more
}

var kindOrder = func() map[string]int {
	m := map[string]int{}
	for i, k := range TargetKinds() {
		m[k] = i
	}
	return m
}()

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Subject.ID != b.Subject.ID {
			return a.Subject.ID < b.Subject.ID
		}
		if kindOrder[a.Target.Kind] != kindOrder[b.Target.Kind] {
			return kindOrder[a.Target.Kind] < kindOrder[b.Target.Kind]
		}
		return a.Target.Key() < b.Target.Key()
	})
}
