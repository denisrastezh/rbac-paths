// Package cli is the rbac-paths command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
	"github.com/denisrastezh/rbac-paths/internal/live"
	"github.com/denisrastezh/rbac-paths/internal/paths"
	"github.com/denisrastezh/rbac-paths/internal/rbac"
	"github.com/denisrastezh/rbac-paths/internal/report"
)

// Version is the tool version.
const Version = "0.1.0"

// Exit codes.
const (
	ExitOK    = 0
	ExitFound = 1
	ExitError = 2
)

const usage = `rbac-paths finds privilege-escalation paths in Kubernetes RBAC.

Usage:
  rbac-paths scan [input] [output] [options]
  rbac-paths who-can-reach secret/<namespace>/<name> [input] [output] [options]
  rbac-paths rules
  rbac-paths version

Input (one of):
  -f, --file FILE      a dump from:
                       kubectl get serviceaccounts,roles,clusterroles,rolebindings,clusterrolebindings,pods -A -o json
                       Use - for standard input. Repeat to read several files.
  --live               read the cluster of the current kubeconfig, with get and list only
  --kubeconfig FILE    kubeconfig for --live (default $KUBECONFIG or ~/.kube/config)
  --context NAME       kubeconfig context for --live (default the current context)

Output:
  --json               JSON instead of text
  --sarif              SARIF 2.1.0 instead of text
  --fail-on KINDS      exit 1 if a path reaches one of these targets, comma-separated,
                       or "any". cluster-admin counts for every target. Targets: %s

Options:
  --subject ID         only paths from this subject, such as sa/build/ci-runner,
                       user/alice or group/devs, and from the groups it is in.
                       Repeatable
  --max-paths N        equally short paths shown per finding (default 3)
  --max-findings N     stop after N findings (default 10000); --fail-on then
                       exits 2 unless a kept finding matches
  --max-input-mb N     largest input accepted (default 256)
  --max-objects N      most objects accepted (default 500000)
  --timeout D          give up after this long, such as 30s or 5m (default 5m)

Exit codes: 0 no matching path, 1 a --fail-on target was reached, 2 error
or, with --fail-on, a search stopped by --max-findings.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type options struct {
	files       multi
	live        bool
	kubeconfig  string
	context     string
	json        bool
	sarif       bool
	failOn      string
	subjects    multi
	maxPaths    int
	maxFindings int
	maxInputMB  int
	maxObjects  int
	timeout     time.Duration
}

func newFlags(o *options, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("rbac-paths", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	fs.Var(&o.files, "f", "")
	fs.Var(&o.files, "file", "")
	fs.BoolVar(&o.live, "live", false, "")
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "")
	fs.StringVar(&o.context, "context", "", "")
	fs.BoolVar(&o.json, "json", false, "")
	fs.BoolVar(&o.sarif, "sarif", false, "")
	fs.StringVar(&o.failOn, "fail-on", "", "")
	fs.Var(&o.subjects, "subject", "")
	fs.IntVar(&o.maxPaths, "max-paths", paths.DefaultOptions.MaxPaths, "")
	fs.IntVar(&o.maxFindings, "max-findings", paths.DefaultOptions.MaxFindings, "")
	fs.IntVar(&o.maxInputMB, "max-input-mb", int(k8s.DefaultLimits.MaxBytes>>20), "")
	fs.IntVar(&o.maxObjects, "max-objects", k8s.DefaultLimits.MaxObjects, "")
	fs.DurationVar(&o.timeout, "timeout", 5*time.Minute, "")
	return fs
}

// parse accepts flags before and after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// Env is what a run reads and writes. Tests replace every part.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Open   func(string) (io.ReadCloser, error)
	// Live reads a cluster. Nil uses the kubeconfig.
	Live func(ctx context.Context, kubeconfig, context string, ld *k8s.Loader) ([]string, error)
	// Context is the parent of the run's --timeout context. Nil is Background.
	Context context.Context
}

// Run runs the command line and returns the exit code.
func Run(args []string, env Env) int {
	if env.Open == nil {
		env.Open = func(p string) (io.ReadCloser, error) { return os.Open(p) }
	}
	if env.Live == nil {
		env.Live = readLive
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(env.Stderr, "rbac-paths: "+format+"\n", a...)
		return ExitError
	}
	if len(args) == 0 {
		fmt.Fprintf(env.Stderr, usage, strings.Join(paths.TargetKinds(), ", "))
		return ExitError
	}
	switch args[0] {
	case "version", "--version", "-version":
		fmt.Fprintf(env.Stdout, "rbac-paths %s\n", Version)
		return ExitOK
	case "help", "--help", "-help", "-h":
		fmt.Fprintf(env.Stdout, usage, strings.Join(paths.TargetKinds(), ", "))
		return ExitOK
	case "rules":
		printRules(env.Stdout)
		return ExitOK
	case "scan", "who-can-reach":
	default:
		return fail("unknown command %q; run rbac-paths help", args[0])
	}
	cmd := args[0]
	var o options
	pos, err := parse(newFlags(&o, env.Stderr), args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(env.Stdout, usage, strings.Join(paths.TargetKinds(), ", "))
			return ExitOK
		}
		return fail("%v", err)
	}
	var query *paths.Target
	switch {
	case cmd == "scan" && len(pos) > 0:
		return fail("scan takes no arguments, found %q", pos[0])
	case cmd == "who-can-reach" && len(pos) != 1:
		return fail("who-can-reach needs exactly one object, such as secret/prod/db-credentials")
	case cmd == "who-can-reach":
		q, err := parseQuery(pos[0])
		if err != nil {
			return fail("%v", err)
		}
		query = &q
	}
	if o.json && o.sarif {
		return fail("choose one of --json and --sarif")
	}
	if o.live == (len(o.files) > 0) {
		return fail("pass -f <dump.json> or --live")
	}
	if o.maxPaths < 1 || o.maxFindings < 1 || o.maxInputMB < 1 || o.maxObjects < 1 || o.timeout <= 0 {
		return fail("--max-paths, --max-findings, --max-input-mb, --max-objects and --timeout must be positive")
	}
	failOn, err := parseFailOn(o.failOn)
	if err != nil {
		return fail("%v", err)
	}

	parent := env.Context
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, o.timeout)
	defer cancel()
	ld := k8s.NewLoader(k8s.Limits{MaxBytes: int64(o.maxInputMB) << 20, MaxObjects: o.maxObjects})
	var warnings []string
	input := ""
	if o.live {
		w, err := env.Live(ctx, o.kubeconfig, o.context, ld)
		if err != nil {
			return fail("%s", report.Clean(err.Error()))
		}
		warnings = append(warnings, w...)
	} else {
		for _, f := range o.files {
			if err := readFile(env, f, ld); err != nil {
				return fail("%s: %s", report.Clean(f), report.Clean(err.Error()))
			}
		}
		if len(o.files) == 1 && o.files[0] != "-" {
			input = o.files[0]
		}
	}
	cluster := ld.Cluster()
	idx, err := rbac.Resolve(cluster)
	if err != nil {
		return fail("%v", err)
	}
	g, err := paths.Build(cluster, idx)
	if err != nil {
		return fail("%v; narrow the input, for example to fewer namespaces", err)
	}
	res, err := paths.Search(ctx, g, paths.Options{MaxPaths: o.maxPaths, MaxFindings: o.maxFindings, Subjects: o.subjects})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fail("the analysis did not finish within --timeout %s; raise it or narrow the run with --subject", o.timeout)
		}
		return fail("%v", err)
	}
	findings := res.Findings
	if query != nil {
		findings = whoCanReach(findings, *query)
	}
	warnings = append(warnings, cluster.Warnings...)
	warnings = append(warnings, idx.Warnings...)
	warnings = append(warnings, subjectWarnings(res.Unmatched)...)
	rep := &report.Report{
		Tool: "rbac-paths", Version: Version, Schema: 1, Findings: findings, Warnings: warnings, Input: input,
		Summary: report.Summary{Objects: cluster.Objects, Subjects: countSubjects(findings), Findings: len(findings),
			Truncated: res.Truncated, Groups: res.Groups},
	}
	if res.Truncated {
		rep.Summary.MaxFindings = o.maxFindings
	}
	if query != nil {
		rep.Query = queryText(*query)
	}
	switch {
	case o.json:
		err = report.JSON(env.Stdout, rep)
	case o.sarif:
		err = report.SARIF(env.Stdout, rep)
	default:
		err = report.Text(env.Stdout, rep)
	}
	if err != nil {
		return fail("cannot write the output: %v", err)
	}
	for _, f := range findings {
		if gateMatches(f.Target, failOn) {
			return ExitFound
		}
	}
	// A --subject with nothing to search cannot pass a gate.
	if len(failOn) > 0 {
		for _, n := range res.Unmatched {
			if !n.Searchable() {
				return fail("--subject %s matches nothing in the input, so --fail-on cannot pass", report.Clean(n.ID))
			}
		}
	}
	// A truncated search did not check every subject. A gate must not pass
	// on a partial result, so it fails closed.
	if res.Truncated && len(failOn) > 0 {
		return fail("--max-findings %d stopped the search before every subject was checked, so --fail-on cannot pass; raise --max-findings or narrow the run with --subject", o.maxFindings)
	}
	return ExitOK
}

// gateMatches reports whether a finding's target trips --fail-on. It uses
// the same implies relation as dominance, so a cluster-admin finding, which
// hides the weaker targets it implies, trips every kind.
func gateMatches(t paths.Target, failOn map[string]bool) bool {
	if failOn["any"] {
		return true
	}
	for k := range failOn {
		if t.ImpliesKind(k) {
			return true
		}
	}
	return false
}

func subjectWarnings(ns []paths.SubjectNote) []string {
	var out []string
	for _, n := range ns {
		switch {
		case n.Unreadable:
			out = append(out, fmt.Sprintf("--subject %s is not sa/<namespace>/<name>, user/<name> or group/<name>; nothing was searched for it", n.ID))
		case len(n.Groups) == 0:
			out = append(out, fmt.Sprintf("--subject %s is not in the input, and neither is any group it is in; nothing was searched for it", n.ID))
		default:
			out = append(out, fmt.Sprintf("--subject %s is not in the input; only its groups were searched: %s", n.ID, strings.Join(n.Groups, ", ")))
		}
	}
	return out
}

func readFile(env Env, name string, ld *k8s.Loader) error {
	if name == "-" {
		return ld.Read(env.Stdin)
	}
	f, err := env.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return ld.Read(f)
}

func readLive(ctx context.Context, kubeconfig, kctx string, ld *k8s.Loader) ([]string, error) {
	t, err := live.Resolve(kubeconfig, kctx)
	if err != nil {
		return nil, err
	}
	c, err := live.NewClient(ctx, t)
	if err != nil {
		return nil, err
	}
	w, err := c.Read(ctx, ld)
	return append(c.Notice, w...), err
}

func parseFailOn(s string) (map[string]bool, error) {
	out := map[string]bool{}
	if s == "" {
		return out, nil
	}
	kinds := paths.TargetKinds()
	for _, k := range strings.Split(s, ",") {
		k = strings.TrimSpace(k)
		if k != "any" && !slices.Contains(kinds, k) {
			return nil, fmt.Errorf("--fail-on: unknown target %q; use any or %s", k, strings.Join(kinds, ", "))
		}
		out[k] = true
	}
	return out, nil
}

func parseQuery(s string) (paths.Target, error) {
	parts := strings.Split(s, "/")
	if len(parts) != 3 || parts[0] != "secret" || parts[1] == "" || parts[2] == "" {
		return paths.Target{}, fmt.Errorf("cannot read %q; use secret/<namespace>/<name>", report.Clean(s))
	}
	return paths.Target{Kind: paths.TSecrets, Namespace: parts[1], Resource: "secrets", Names: []string{parts[2]}}, nil
}

func queryText(t paths.Target) string {
	return "secret/" + t.Namespace + "/" + t.Names[0]
}

// whoCanReach keeps, per subject, the shortest finding whose target implies q.
func whoCanReach(fs []paths.Finding, q paths.Target) []paths.Finding {
	best := map[string]int{}
	var order []string
	for i, f := range fs {
		if !f.Target.Implies(q) {
			continue
		}
		j, ok := best[f.Subject.ID]
		if !ok {
			order = append(order, f.Subject.ID)
			best[f.Subject.ID] = i
			continue
		}
		if f.Length < fs[j].Length {
			best[f.Subject.ID] = i
		}
	}
	out := make([]paths.Finding, 0, len(order))
	for _, id := range order {
		out = append(out, fs[best[id]])
	}
	return out
}

func countSubjects(fs []paths.Finding) int {
	seen := map[string]bool{}
	for _, f := range fs {
		seen[f.Subject.ID] = true
	}
	return len(seen)
}

func printRules(w io.Writer) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tNEEDS\tSOURCE")
	for _, t := range paths.Techniques {
		kind := "step"
		if t.Target {
			kind = "target"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.ID, kind, t.Requires, t.Source)
	}
	tw.Flush()
}
