package paths

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"testing"
	"time"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
	"github.com/denisrastezh/rbac-paths/internal/rbac"
)

// byteSource turns fuzz input into choices. It returns zero once empty.
type byteSource struct {
	b []byte
	i int
}

func (s *byteSource) next(n int) int {
	if n <= 1 || s.i >= len(s.b) {
		return 0
	}
	v := int(s.b[s.i]) % n
	s.i++
	return v
}

var (
	genNS     = []string{"a", "b", "kube-system"}
	genSA     = []string{"default", "x", "y"}
	genVerbs  = []string{"get", "list", "watch", "create", "update", "patch", "bind", "escalate", "impersonate", "*", "delete"}
	genGroups = []string{"", "apps", "batch", "rbac.authorization.k8s.io", "admissionregistration.k8s.io", "*"}
	genRes    = []string{"secrets", "pods", "pods/exec", "pods/attach", "nodes/proxy", "serviceaccounts", "serviceaccounts/token",
		"users", "groups", "roles", "clusterroles", "rolebindings", "clusterrolebindings", "mutatingwebhookconfigurations",
		"validatingwebhookconfigurations", "deployments", "jobs", "*", "*/exec", "configmaps"}
	genNames  = [][]string{nil, nil, nil, {"x"}, {"default"}, {""}, {"p0", "p1"}, {"cluster-admin"}}
	genGroupS = []string{"system:serviceaccounts", "system:serviceaccounts:a", "system:serviceaccounts:b", "system:authenticated", "system:unauthenticated", "devs"}
	genUsers  = []string{"alice", "system:anonymous", "system:serviceaccount:a:x", "system:serviceaccount:b:default"}
)

func pick[T any](s *byteSource, xs []T) T { return xs[s.next(len(xs))] }

func someOf(s *byteSource, xs []string, max int) []string {
	n := 1 + s.next(max)
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, pick(s, xs))
	}
	return out
}

// genCluster builds a small random cluster from bytes.
func genCluster(data []byte) *k8s.Cluster {
	s := &byteSource{b: data}
	c := &k8s.Cluster{}
	for i, n := 0, s.next(6); i < n; i++ {
		c.ServiceAccounts = append(c.ServiceAccounts, k8s.ServiceAccount{Meta: k8s.Meta{Name: pick(s, genSA), Namespace: pick(s, genNS)}})
	}
	for i, n := 0, s.next(5); i < n; i++ {
		p := k8s.Pod{Meta: k8s.Meta{Name: fmt.Sprintf("p%d", i), Namespace: pick(s, genNS)}, ServiceAccountName: pick(s, genSA), Phase: pick(s, []string{"Running", "", "Pending", "Succeeded"})}
		if s.next(3) == 0 {
			f := false
			p.AutomountToken = &f
		}
		c.Pods = append(c.Pods, p)
	}
	nRoles := 1 + s.next(7)
	for i := 0; i < nRoles; i++ {
		r := k8s.Role{Kind: k8s.KindClusterRole, Meta: k8s.Meta{Name: fmt.Sprintf("r%d", i), Labels: map[string]string{"l": pick(s, []string{"1", "2"})}}}
		if s.next(3) == 0 {
			r.Kind = k8s.KindRole
			r.Meta.Namespace = pick(s, genNS)
			r.Meta.Labels = nil
		}
		for j, m := 0, s.next(4); j < m; j++ {
			r.Rules = append(r.Rules, k8s.PolicyRule{
				Verbs: someOf(s, genVerbs, 3), APIGroups: someOf(s, genGroups, 2), Resources: someOf(s, genRes, 3), ResourceNames: pick(s, genNames),
			})
		}
		if r.Kind == k8s.KindClusterRole && s.next(4) == 0 {
			r.Aggregation = &k8s.AggregationRule{ClusterRoleSelectors: []k8s.LabelSelector{{MatchLabels: map[string]string{"l": pick(s, []string{"1", "2"})}}}}
		}
		c.Roles = append(c.Roles, r)
	}
	for i, n := 0, 1+s.next(8); i < n; i++ {
		target := c.Roles[s.next(len(c.Roles))]
		b := k8s.Binding{Kind: k8s.KindClusterRoleBinding, Meta: k8s.Meta{Name: fmt.Sprintf("b%d", i)}, RoleRef: k8s.RoleRef{Kind: target.Kind, Name: target.Meta.Name}}
		if target.Kind == k8s.KindRole {
			b.Kind = k8s.KindRoleBinding
			b.Meta.Namespace = target.Meta.Namespace
		} else if s.next(2) == 0 {
			b.Kind = k8s.KindRoleBinding
			b.Meta.Namespace = pick(s, genNS)
		}
		for j, m := 0, 1+s.next(3); j < m; j++ {
			switch s.next(3) {
			case 0:
				b.Subjects = append(b.Subjects, k8s.Subject{Kind: "ServiceAccount", Name: pick(s, genSA), Namespace: pick(s, genNS)})
			case 1:
				b.Subjects = append(b.Subjects, k8s.Subject{Kind: "User", Name: pick(s, genUsers)})
			default:
				b.Subjects = append(b.Subjects, k8s.Subject{Kind: "Group", Name: pick(s, genGroupS)})
			}
		}
		c.Bindings = append(c.Bindings, b)
	}
	return c
}

// oracle computes, by plain Bellman-Ford relaxation instead of BFS, the
// findings Search must return for one start node.
func oracle(g *Graph, s int) map[string]int {
	type state struct {
		node   int
		direct bool
	}
	const inf = 1 << 30
	dist := map[state]int{{s, true}: 0}
	for changed := true; changed; {
		changed = false
		for st, d := range dist {
			for _, e := range g.out[st.node] {
				direct := st.direct
				if st.node == s && e.step.Technique == SGroupMember {
					direct = false
				}
				ns := state{e.to, direct}
				if old, ok := dist[ns]; !ok || d+1 < old {
					dist[ns] = d + 1
					changed = true
				}
			}
		}
	}
	best := map[string]int{}
	bestDirect := map[string]int{}
	targets := map[string]Target{}
	for st, d := range dist {
		for _, t := range g.term[st.node] {
			k := t.target.Key()
			targets[k] = t.target
			if v, ok := best[k]; !ok || d+1 < v {
				best[k] = d + 1
			}
			if st.direct {
				if v, ok := bestDirect[k]; !ok || d+1 < v {
					bestDirect[k] = d + 1
				}
			}
		}
	}
	kept := map[string]int{}
	for k, l := range best {
		if bd, ok := bestDirect[k]; ok && bd == l {
			kept[k] = l
		}
	}
	out := map[string]int{}
	for k, l := range kept {
		dominated := false
		for k2, l2 := range best {
			if k2 != k && l2 <= l && targets[k2].Implies(targets[k]) {
				dominated = true
			}
		}
		if !dominated {
			out[k] = l
		}
	}
	_ = inf
	return out
}

// checkPath walks a printed path on the graph and checks it is real,
// simple, of the stated length, and minimal.
func checkPath(t *testing.T, g *Graph, f Finding, p []Step) {
	t.Helper()
	if len(p) != f.Length {
		t.Fatalf("%s → %s: path has %d steps, finding says %d", f.Subject.ID, f.Target.Key(), len(p), f.Length)
	}
	cur := g.index[f.Subject.ID]
	seen := map[int]bool{cur: true}
	for i, st := range p {
		// No node before the last step may hold a target that implies this
		// one: that would be a shorter path.
		if i < len(p)-1 {
			for _, term := range g.term[cur] {
				if term.target.Implies(f.Target) {
					t.Fatalf("%s → %s: node %s at step %d already reaches %s, so the path is not minimal", f.Subject.ID, f.Target.Key(), g.nodes[cur].id, i, term.target.Key())
				}
			}
			found := -1
			for _, e := range g.out[cur] {
				if e.step.Technique == st.Technique && e.step.Text == st.Text && e.step.To == st.To {
					found = e.to
					break
				}
			}
			if found < 0 {
				t.Fatalf("%s: step %d %q is not an edge of %s", f.Subject.ID, i, st.Text, g.nodes[cur].id)
			}
			if i == 0 && st.Technique == SGroupMember {
				t.Fatalf("%s: a path starts with group membership", f.Subject.ID)
			}
			if seen[found] {
				t.Fatalf("%s: path revisits %s", f.Subject.ID, g.nodes[found].id)
			}
			seen[found] = true
			cur = found
			continue
		}
		ok := false
		for _, term := range g.term[cur] {
			if term.target.Key() == f.Target.Key() && term.step.Text == st.Text {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("%s: last step %q is not a target of %s", f.Subject.ID, st.Text, g.nodes[cur].id)
		}
	}
}

func checkSearch(t *testing.T, c *k8s.Cluster, opt Options) (findings, multiStep int) {
	t.Helper()
	idx, err := rbac.Resolve(c)
	if err != nil {
		return 0, 0
	}
	g, err := Build(c, idx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := Search(ctx, g, opt)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	got := map[string]map[string]int{}
	for _, f := range res.Findings {
		if len(f.Paths) == 0 || len(f.Paths) > opt.MaxPaths {
			t.Fatalf("%s: %d paths", f.Subject.ID, len(f.Paths))
		}
		for _, p := range f.Paths {
			checkPath(t, g, f, p)
		}
		if got[f.Subject.ID] == nil {
			got[f.Subject.ID] = map[string]int{}
		}
		if _, dup := got[f.Subject.ID][f.Target.Key()]; dup {
			t.Fatalf("%s: target %s reported twice", f.Subject.ID, f.Target.Key())
		}
		got[f.Subject.ID][f.Target.Key()] = f.Length
		findings++
		if f.Length > 1 {
			multiStep++
		}
	}
	if res.Truncated {
		return findings, multiStep
	}
	for i, n := range g.nodes {
		if n.hub {
			continue
		}
		want := oracle(g, i)
		have := got[n.id]
		if len(want) != len(have) {
			t.Fatalf("%s: oracle %v, search %v", n.id, want, have)
		}
		for k, l := range want {
			if have[k] != l {
				t.Fatalf("%s → %s: oracle length %d, search %d", n.id, k, l, have[k])
			}
		}
	}
	if !sort.SliceIsSorted(res.Findings, func(i, j int) bool { return res.Findings[i].Subject.ID < res.Findings[j].Subject.ID }) {
		t.Fatal("findings are not sorted by subject")
	}
	return findings, multiStep
}

func TestSearchMatchesOracle(t *testing.T) {
	rng := rand.New(rand.NewSource(112))
	total, multi := 0, 0
	for i := 0; i < 1500; i++ {
		data := make([]byte, 40+rng.Intn(200))
		rng.Read(data)
		f, m := checkSearch(t, genCluster(data), Options{MaxPaths: 1 + i%4, MaxFindings: 100_000})
		total += f
		multi += m
	}
	// The generator must exercise the search, not only empty clusters.
	if total < 3000 || multi < 500 {
		t.Fatalf("generator too weak: %d findings, %d with more than one step", total, multi)
	}
	t.Logf("%d findings, %d with more than one step", total, multi)
}

func FuzzSearch(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("rbac-paths minimal path search seed 1"))
	f.Add([]byte{5, 2, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		checkSearch(t, genCluster(data), Options{MaxPaths: 3, MaxFindings: 100_000})
	})
}
