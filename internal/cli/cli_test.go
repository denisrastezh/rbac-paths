package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
	"github.com/denisrastezh/rbac-paths/internal/paths"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const fixtures = "../../testdata/clusters"
const golden = "../../testdata/golden"

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errOut})
	return code, out.String(), errOut.String()
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join(golden, name)
	if *update {
		if err := os.MkdirAll(golden, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("missing golden file %s; run go test ./internal/cli -update", p)
	}
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("%s differs from the golden file.\n--- got ---\n%s", name, got)
	}
}

func fixtureFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(fixtures, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	return files
}

// Inputs are given by relative path so that golden SARIF locations are stable.
func rel(f string) string { return filepath.ToSlash(f) }

func TestGoldenText(t *testing.T) {
	for _, f := range fixtureFiles(t) {
		base := strings.TrimSuffix(filepath.Base(f), ".json")
		t.Run(base, func(t *testing.T) {
			code, out, errOut := run(t, "", "scan", "-f", rel(f))
			if code != ExitOK || errOut != "" {
				t.Fatalf("exit %d, stderr %q", code, errOut)
			}
			checkGolden(t, base+".txt", out)
		})
	}
}

func TestGoldenJSONAndSARIF(t *testing.T) {
	for _, base := range []string{"01-ci-runner-to-cluster-admin", "03-exec-token-theft", "09-group-subjects"} {
		f := rel(filepath.Join(fixtures, base+".json"))
		_, out, _ := run(t, "", "scan", "-f", f, "--json")
		checkGolden(t, base+".json", out)
		_, out, _ = run(t, "", "scan", "-f", f, "--sarif")
		checkGolden(t, base+".sarif", out)
	}
}

func TestGoldenWhoCanReach(t *testing.T) {
	cases := map[string][]string{
		"who-can-reach-db-credentials.txt": {"who-can-reach", "secret/payments/db-credentials", "-f", rel(filepath.Join(fixtures, "02-secrets-readers.json"))},
		"who-can-reach-legacy.txt":         {"who-can-reach", "-f", rel(filepath.Join(fixtures, "12-default-service-accounts.json")), "secret/legacy/app-config"},
		"who-can-reach-public.txt":         {"who-can-reach", "secret/public-config/banner", "-f", rel(filepath.Join(fixtures, "09-group-subjects.json"))},
		"who-can-reach-nobody.txt":         {"who-can-reach", "secret/nowhere/x", "-f", rel(filepath.Join(fixtures, "02-secrets-readers.json"))},
		"who-can-reach-db.json":            {"who-can-reach", "secret/payments/db-credentials", "--json", "-f", rel(filepath.Join(fixtures, "02-secrets-readers.json"))},
	}
	for name, args := range cases {
		code, out, errOut := run(t, "", args...)
		if code != ExitOK || errOut != "" {
			t.Fatalf("%s: exit %d, stderr %q", name, code, errOut)
		}
		checkGolden(t, name, out)
	}
}

type jsonReport struct {
	Findings []paths.Finding `json:"findings"`
	Summary  struct {
		Objects int `json:"objects"`
	} `json:"summary"`
}

// The fixtures must cover every target type and every step technique, the
// negative fixtures must give zero paths, and there must be at least 12
// positive fixtures.
func TestFixtureCoverage(t *testing.T) {
	targets := map[string]bool{}
	steps := map[string]bool{}
	positive, negative := 0, 0
	for _, f := range fixtureFiles(t) {
		_, out, _ := run(t, "", "scan", "-f", f, "--json")
		var r jsonReport
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		isNegative := strings.Contains(filepath.Base(f), "-none-")
		switch {
		case isNegative && len(r.Findings) > 0:
			t.Errorf("%s is a negative fixture but has %d findings", f, len(r.Findings))
		case isNegative:
			negative++
		case len(r.Findings) == 0:
			t.Errorf("%s has no findings", f)
		default:
			positive++
		}
		for _, fd := range r.Findings {
			targets[fd.Target.Kind] = true
			for _, p := range fd.Paths {
				for _, s := range p {
					steps[s.Technique] = true
				}
			}
		}
	}
	if positive < 12 || negative < 2 {
		t.Errorf("%d positive and %d negative fixtures", positive, negative)
	}
	for _, tq := range paths.Techniques {
		if tq.Target && !targets[tq.ID] {
			t.Errorf("no fixture reaches target %s", tq.ID)
		}
		if !steps[tq.ID] {
			t.Errorf("no fixture path uses technique %s", tq.ID)
		}
	}
}

// No output format ever prints a Secret value, a pod environment value or
// an annotation, even though the fixtures contain them.
func TestNoSecretValuesInOutput(t *testing.T) {
	forbidden := []string{"FICTIONAL-SECRET-VALUE", "FICTIONAL-ENV-VALUE", "FICTIONAL-ANNOTATION", "ZmljdGlvbmFs", "fictional-value"}
	for _, f := range fixtureFiles(t) {
		for _, format := range [][]string{nil, {"--json"}, {"--sarif"}} {
			args := append([]string{"scan", "-f", f}, format...)
			_, out, errOut := run(t, "", args...)
			for _, s := range forbidden {
				if strings.Contains(out, s) || strings.Contains(errOut, s) {
					t.Fatalf("%s %v printed %q", f, format, s)
				}
			}
		}
	}
}

func TestFailOn(t *testing.T) {
	f := rel(filepath.Join(fixtures, "01-ci-runner-to-cluster-admin.json"))
	none := rel(filepath.Join(fixtures, "20-none-least-privilege.json"))
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"scan", "-f", f}, ExitOK},
		{[]string{"scan", "-f", f, "--fail-on", "cluster-admin"}, ExitFound},
		{[]string{"scan", "-f", f, "--fail-on", "cluster-admin,secrets"}, ExitFound},
		{[]string{"scan", "-f", f, "--fail-on", " secrets "}, ExitFound},
		// cluster-admin implies every target, so it trips every kind.
		{[]string{"scan", "-f", f, "--fail-on", "impersonate"}, ExitFound},
		{[]string{"scan", "-f", f, "--subject", "sa/build/ci-runner", "--fail-on", "impersonate"}, ExitFound},
		{[]string{"scan", "-f", rel(filepath.Join(fixtures, "02-secrets-readers.json")), "--fail-on", "impersonate"}, ExitOK},
		// A misspelt --subject whose groups are not in the input either has
		// nothing to search, so a gate cannot pass (Review 2, N3).
		{[]string{"scan", "-f", f, "--subject", "sa/build/ci-runer", "--fail-on", "any"}, ExitError},
		{[]string{"scan", "-f", f, "--subject", "sa/build/ci-runer"}, ExitOK},
		{[]string{"scan", "-f", f, "--subject", "sa/build/ci-runer", "--subject", "sa/build/ci-runner", "--fail-on", "impersonate"}, ExitFound},
		{[]string{"scan", "-f", f, "--fail-on", "any"}, ExitFound},
		{[]string{"scan", "-f", f, "--fail-on", "any", "--sarif"}, ExitFound},
		{[]string{"scan", "-f", none, "--fail-on", "any"}, ExitOK},
		{[]string{"scan", "-f", f, "--fail-on", "root"}, ExitError},
		{[]string{"scan", "-f", f, "--fail-on", "cluster-admin,"}, ExitError},
		{[]string{"who-can-reach", "secret/prod/x", "-f", f, "--fail-on", "secrets"}, ExitFound},
		{[]string{"who-can-reach", "secret/build/zz", "-f", f, "--fail-on", "secrets"}, ExitFound},
		{[]string{"who-can-reach", "secret/build/zz", "-f", none, "--fail-on", "secrets"}, ExitOK},
	}
	for _, c := range cases {
		if code, _, errOut := run(t, "", c.args...); code != c.code {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, code, c.code, errOut)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	f := rel(filepath.Join(fixtures, "01-ci-runner-to-cluster-admin.json"))
	cases := map[string][]string{
		"no command":       {},
		"unknown command":  {"attack"},
		"no input":         {"scan"},
		"both inputs":      {"scan", "-f", f, "--live"},
		"both formats":     {"scan", "-f", f, "--json", "--sarif"},
		"scan argument":    {"scan", "extra", "-f", f},
		"no query":         {"who-can-reach", "-f", f},
		"two queries":      {"who-can-reach", "secret/a/b", "secret/c/d", "-f", f},
		"bad query":        {"who-can-reach", "pod/a/b", "-f", f},
		"short query":      {"who-can-reach", "secret/a", "-f", f},
		"empty query part": {"who-can-reach", "secret//b", "-f", f},
		"bad flag":         {"scan", "--nope"},
		"zero paths":       {"scan", "-f", f, "--max-paths", "0"},
		"negative timeout": {"scan", "-f", f, "--timeout", "-1s"},
		"missing file":     {"scan", "-f", "testdata/does-not-exist.json"},
		"tiny input limit": {"scan", "-f", f, "--max-objects", "2"},
	}
	for name, args := range cases {
		code, _, errOut := run(t, "", args...)
		if code != ExitError || errOut == "" {
			t.Errorf("%s: exit %d, stderr %q", name, code, errOut)
		}
	}
}

func TestStdinAndMultipleFiles(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(fixtures, "01-ci-runner-to-cluster-admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, string(data), "scan", "-f", "-", "--json")
	if code != ExitOK || !strings.Contains(out, `"cluster-admin"`) {
		t.Fatalf("stdin: exit %d", code)
	}
	// Two files that only together hold the path.
	split := t.TempDir()
	a := filepath.Join(split, "a.json")
	b := filepath.Join(split, "b.json")
	os.WriteFile(a, []byte(`{"kind":"ClusterRole","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"name":"r"},"rules":[{"verbs":["get"],"apiGroups":[""],"resources":["secrets"]}]}`), 0o600)
	os.WriteFile(b, []byte(`{"kind":"ClusterRoleBinding","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"r"},"subjects":[{"kind":"User","name":"u"}]}`), 0o600)
	code, out, _ = run(t, "", "scan", "-f", a, "--file", b)
	if code != ExitOK || !strings.Contains(out, "user/u reaches read Secrets in every namespace") {
		t.Fatalf("two files: %d %s", code, out)
	}
}

func TestOtherCommands(t *testing.T) {
	if code, out, _ := run(t, "", "version"); code != ExitOK || out != "rbac-paths "+Version+"\n" {
		t.Errorf("version: %d %q", code, out)
	}
	for _, h := range []string{"help", "--help", "-h"} {
		if code, out, _ := run(t, "", h); code != ExitOK || !strings.Contains(out, "who-can-reach") {
			t.Errorf("%s: %d", h, code)
		}
	}
	if code, out, _ := run(t, "", "scan", "-help"); code != ExitOK || !strings.Contains(out, "Usage") {
		t.Errorf("scan -help: %d", code)
	}
	code, out, _ := run(t, "", "rules")
	if code != ExitOK {
		t.Fatal(code)
	}
	for _, tq := range paths.Techniques {
		if !strings.Contains(out, tq.ID) || !strings.Contains(out, tq.Source) {
			t.Errorf("rules output misses %s", tq.ID)
		}
	}
}

func TestLiveWiring(t *testing.T) {
	var gotKubeconfig, gotContext string
	env := Env{
		Stdout: io.Discard, Stderr: io.Discard,
		Live: func(_ context.Context, kc, kctx string, ld *k8s.Loader) ([]string, error) {
			gotKubeconfig, gotContext = kc, kctx
			err := ld.Read(strings.NewReader(`{"kind":"List","items":[
			 {"kind":"ClusterRole","metadata":{"name":"r"},"rules":[{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}]},
			 {"kind":"ClusterRoleBinding","metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"r"},"subjects":[{"kind":"User","name":"u"}]}]}`))
			return []string{"note from live"}, err
		},
	}
	var out bytes.Buffer
	env.Stdout = &out
	code := Run([]string{"scan", "--live", "--kubeconfig", "kc", "--context", "ctx", "--fail-on", "cluster-admin"}, env)
	if code != ExitFound || gotKubeconfig != "kc" || gotContext != "ctx" || !strings.Contains(out.String(), "note from live") {
		t.Fatalf("exit %d, kubeconfig %q, context %q, out %s", code, gotKubeconfig, gotContext, out.String())
	}
	env.Live = func(context.Context, string, string, *k8s.Loader) ([]string, error) {
		return nil, errors.New("cannot reach \x1b[31mserver")
	}
	var errOut bytes.Buffer
	env.Stderr = &errOut
	if code := Run([]string{"scan", "--live"}, env); code != ExitError || strings.Contains(errOut.String(), "\x1b") {
		t.Fatalf("live error: exit %d, stderr %q", code, errOut.String())
	}
	// The real live reader fails cleanly on a missing kubeconfig.
	env = Env{Stdout: io.Discard, Stderr: &errOut}
	if code := Run([]string{"scan", "--live", "--kubeconfig", filepath.Join(t.TempDir(), "none")}, env); code != ExitError {
		t.Fatalf("missing kubeconfig: exit %d", code)
	}
}

func TestTimeout(t *testing.T) {
	f := rel(filepath.Join(fixtures, "13-deployments-anywhere.json"))
	// A deadline already in the past, so the result does not depend on
	// the clock's resolution.
	past, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	var errOut bytes.Buffer
	code := Run([]string{"scan", "-f", f, "--timeout", "1ns"}, Env{Stdout: io.Discard, Stderr: &errOut, Context: past})
	if code != ExitError || !strings.Contains(errOut.String(), "--timeout") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}

func TestHostileNamesAreEscaped(t *testing.T) {
	in := `{"kind":"List","items":[
	 {"kind":"ClusterRole","metadata":{"name":"r\u001b[2J"},"rules":[{"verbs":["get"],"apiGroups":[""],"resources":["secrets"]}]},
	 {"kind":"ClusterRoleBinding","metadata":{"name":"b\u202egnp.exe"},"roleRef":{"kind":"ClusterRole","name":"r\u001b[2J"},
	  "subjects":[{"kind":"User","name":"eve\nrbac-paths: no paths found"}]}]}`
	for _, format := range []string{"", "--sarif", "--json"} {
		args := []string{"scan", "-f", "-"}
		if format != "" {
			args = append(args, format)
		}
		_, out, _ := run(t, in, args...)
		if strings.ContainsAny(out, "\x1b\u202e") {
			t.Fatalf("%q output carries a raw control character: %q", format, out)
		}
		if format == "" && strings.Contains(out, "\nrbac-paths: no paths found") {
			t.Fatalf("a newline in a name forged an output line: %s", out)
		}
	}
}

func TestWhoCanReachKeepsShortest(t *testing.T) {
	q := paths.Target{Kind: paths.TSecrets, Namespace: "n", Resource: "secrets", Names: []string{"s"}}
	fs := []paths.Finding{
		{Subject: paths.Subject{ID: "a"}, Target: paths.Target{Kind: paths.TSecrets, Resource: "secrets"}, Length: 3},
		{Subject: paths.Subject{ID: "a"}, Target: paths.Target{Kind: paths.TClusterAdmin}, Length: 2},
		{Subject: paths.Subject{ID: "a"}, Target: paths.Target{Kind: paths.TSecrets, Namespace: "n", Resource: "secrets"}, Length: 4},
		{Subject: paths.Subject{ID: "b"}, Target: paths.Target{Kind: paths.TSecrets, Namespace: "m", Resource: "secrets"}, Length: 1},
		{Subject: paths.Subject{ID: "c"}, Target: paths.Target{Kind: paths.TSecrets, Namespace: "n", Resource: "secrets", Names: []string{"t"}}, Length: 1},
		{Subject: paths.Subject{ID: "d"}, Target: paths.Target{Kind: paths.TSecrets, Namespace: "n", Resource: "secrets", Names: []string{"s", "t"}}, Length: 1},
	}
	got := whoCanReach(fs, q)
	var ids []string
	for _, f := range got {
		ids = append(ids, f.Subject.ID)
	}
	if !slices.Equal(ids, []string{"a", "d"}) || got[0].Length != 2 {
		t.Fatalf("got %v, first length %d", ids, got[0].Length)
	}
}

// --subject also searches the groups the subject is in, so a path that
// starts with group membership is never dropped (Review 1, M1).
func TestSubjectSearchesMemberGroups(t *testing.T) {
	f := rel(filepath.Join(fixtures, "09-group-subjects.json"))
	cases := []struct {
		args   []string
		code   int
		want   []string
		reject []string
	}{
		{[]string{"scan", "-f", f, "--subject", "sa/ci/builder", "--fail-on", "any"}, ExitFound,
			[]string{"Also searched the groups these subjects are in, whose paths are shown under the group: group/system:authenticated, group/system:serviceaccounts:ci.",
				"group/system:serviceaccounts:ci (every service account in namespace ci: sa/ci/builder, sa/ci/default, sa/ci/tester) reaches bind clusterroles in every namespace in 3 steps [bind]"},
			[]string{"No escalation paths found", "sa/deploy/release-manager reaches"}},
		{[]string{"scan", "-f", f, "--subject", "sa/ci/builder", "--fail-on", "bind"}, ExitFound, nil, nil},
		{[]string{"scan", "-f", f, "--subject", "sa/ci/builder", "--fail-on", "cluster-admin"}, ExitOK, nil, nil},
		// A subject that is not in the input still has its well-known groups.
		{[]string{"scan", "-f", f, "--subject", "user/alice", "--fail-on", "secrets"}, ExitFound,
			[]string{"group/system:authenticated (every authenticated user and service account) reaches read Secrets in namespace public-config"},
			[]string{"system:serviceaccounts:ci"}},
		{[]string{"scan", "-f", f, "--subject", "user/system:serviceaccount:ci:new-bot", "--fail-on", "bind"}, ExitFound,
			[]string{"group/system:serviceaccounts:ci"}, nil},
		{[]string{"who-can-reach", "secret/deploy/x", "-f", f, "--subject", "sa/ci/builder", "--fail-on", "secrets"}, ExitFound,
			[]string{"group/system:serviceaccounts:ci (every service account in namespace ci"}, nil},
		{[]string{"who-can-reach", "secret/public-config/banner", "-f", f, "--subject", "user/alice"}, ExitOK,
			[]string{"1 finding for 1 subject.", "group/system:authenticated"}, nil},
		// The alias of a service account is that account (Review 2, N2).
		{[]string{"scan", "-f", f, "--subject", "user/system:serviceaccount:deploy:release-manager", "--fail-on", "bind"}, ExitFound,
			[]string{"sa/deploy/release-manager reaches bind clusterroles in every namespace in 1 step [bind]"},
			[]string{"is not in the input"}},
		// A subject with nothing to search fails a gate and warns (N3).
		{[]string{"scan", "-f", f, "--subject", "nobody", "--fail-on", "any"}, ExitError, nil, []string{"reaches"}},
		{[]string{"scan", "-f", f, "--subject", "sa/build", "--fail-on", "any"}, ExitError, nil, nil},
		{[]string{"scan", "-f", f, "--subject", "nobody"}, ExitOK,
			[]string{"No escalation paths found.", "--subject nobody is not sa/<namespace>/<name>, user/<name> or group/<name>"}, []string{"Also searched"}},
		{[]string{"scan", "-f", f, "--subject", "user/alice"}, ExitOK,
			[]string{"--subject user/alice is not in the input; only its groups were searched: group/system:authenticated"}, nil},
	}
	for _, c := range cases {
		code, out, errOut := run(t, "", c.args...)
		if code != c.code {
			t.Errorf("%v: exit %d, want %d (%s)\n%s", c.args, code, c.code, errOut, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: missing %q in:\n%s", c.args, w, out)
			}
		}
		for _, w := range c.reject {
			if strings.Contains(out, w) {
				t.Errorf("%v: unexpected %q in:\n%s", c.args, w, out)
			}
		}
	}
	_, out, _ := run(t, "", "scan", "-f", f, "--subject", "sa/ci/builder", "--json")
	var r struct {
		Summary struct {
			Groups []string `json:"memberGroups"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.Summary.Groups, ",") != "group/system:authenticated,group/system:serviceaccounts:ci" {
		t.Errorf("memberGroups %v", r.Summary.Groups)
	}
}

// --fail-on fails closed when --max-findings stopped the search (Review 1,
// M2): exit 1 if a kept finding matches, else exit 2 naming the limit.
func TestFailOnTruncated(t *testing.T) {
	f := rel(filepath.Join(fixtures, "01-ci-runner-to-cluster-admin.json"))
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"scan", "-f", f, "--max-findings", "1"}, ExitOK},
		{[]string{"scan", "-f", f, "--max-findings", "1", "--fail-on", "cluster-admin"}, ExitError},
		{[]string{"scan", "-f", f, "--max-findings", "1", "--fail-on", "impersonate", "--sarif"}, ExitError},
		{[]string{"scan", "-f", f, "--max-findings", "1", "--fail-on", "secrets"}, ExitFound},
		{[]string{"scan", "-f", f, "--max-findings", "1", "--fail-on", "any", "--json"}, ExitFound},
		{[]string{"who-can-reach", "secret/build/x", "-f", f, "--max-findings", "1", "--fail-on", "secrets"}, ExitError},
		{[]string{"scan", "-f", f, "--max-findings", "3", "--fail-on", "impersonate"}, ExitFound},
		{[]string{"scan", "-f", f, "--max-findings", "3", "--fail-on", "any"}, ExitFound},
	}
	for _, c := range cases {
		code, _, errOut := run(t, "", c.args...)
		if code != c.code {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, code, c.code, errOut)
		}
		if c.code == ExitError && !strings.Contains(errOut, "--max-findings 1 stopped the search") {
			t.Errorf("%v: stderr %q does not name the limit", c.args, errOut)
		}
	}
	code, out, _ := run(t, "", "scan", "-f", f, "--max-findings", "1", "--sarif")
	if code != ExitOK || !strings.Contains(out, `"executionSuccessful": false`) || !strings.Contains(out, "--max-findings 1") {
		t.Errorf("SARIF does not mark the truncation:\n%s", out)
	}
	_, out, _ = run(t, "", "scan", "-f", f, "--max-findings", "1")
	if !strings.Contains(out, "Output stopped at 1 finding by --max-findings.") {
		t.Errorf("text:\n%s", out)
	}
	_, out, _ = run(t, "", "scan", "-f", f, "--sarif")
	if !strings.Contains(out, `"executionSuccessful": true`) {
		t.Errorf("complete SARIF run not marked successful:\n%s", out)
	}
}

// A cluster-admin subject has only its cluster-admin finding, because
// dominance drops the weaker targets it implies. The gate must still trip on
// every kind (Review 2, N1).
func TestFailOnClusterAdminImpliesEveryKind(t *testing.T) {
	const onlyAdmin = `{"apiVersion":"v1","kind":"List","items":[
{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"namespace":"prod","name":"prod-admin"}},
{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"cluster-admin"},
 "rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]},{"nonResourceURLs":["*"],"verbs":["*"]}]},
{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"prod-admin"},
 "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},
 "subjects":[{"kind":"ServiceAccount","name":"prod-admin","namespace":"prod"}]}]}`
	code, out, errOut := run(t, onlyAdmin, "scan", "-f", "-")
	if code != ExitOK || !strings.Contains(out, "1 finding for 1 subject.") || !strings.Contains(out, "sa/prod/prod-admin reaches cluster-admin in 1 step") {
		t.Fatalf("exit %d (%s):\n%s", code, errOut, out)
	}
	for _, k := range append(paths.TargetKinds(), "any") {
		if code, _, errOut := run(t, onlyAdmin, "scan", "-f", "-", "--fail-on", k); code != ExitFound {
			t.Errorf("--fail-on %s: exit %d (%s)", k, code, errOut)
		}
	}
	if code, _, _ := run(t, onlyAdmin, "who-can-reach", "secret/build/zz", "-f", "-", "--fail-on", "secrets"); code != ExitFound {
		t.Errorf("who-can-reach --fail-on secrets: exit %d", code)
	}
}
