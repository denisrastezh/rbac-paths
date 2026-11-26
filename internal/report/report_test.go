package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/denisrastezh/rbac-paths/internal/paths"
	"github.com/denisrastezh/rbac-paths/internal/rbac"
)

func TestClean(t *testing.T) {
	cases := map[string]string{
		"plain":            "plain",
		"sa/ns/name → x":   "sa/ns/name → x",
		"ünïcode-名前":       "ünïcode-名前",
		"a\nb":             `a\u000ab`,
		"a\rb":             `a\u000db`,
		"tab\t":            `tab\u0009`,
		"\x1b[2J":          `\u001b[2J`,
		"del\x7f":          `del\u007f`,
		"bidi\u202egnp":    `bidi\u202egnp`,
		"isolate\u2066x":   `isolate\u2066x`,
		"zero\u200bwidth":  `zero\u200bwidth`,
		"bom\ufeff":        `bom\ufeff`,
		"back\\slash":      `back\u005cslash`,
		"bad utf8 \xff":    `bad utf8 \ufffd`,
		"line\u2028sep":    `line\u2028sep`,
		"soft\u00adhyphen": `soft\u00adhyphen`,
		"tag\U000E0041":    `tag\ue0041`,
	}
	for in, want := range cases {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func sampleReport() *Report {
	step := paths.Step{Technique: paths.SWorkloadCreate, Text: "create pods in namespace prod", To: "pods-in/prod",
		Rule: &paths.StepRule{Binding: rbac.Ref{Kind: "RoleBinding", Namespace: "prod", Name: "deployer"}, Role: rbac.Ref{Kind: "ClusterRole", Name: "edit"},
			Index: 2, From: rbac.Ref{Kind: "ClusterRole", Name: "edit-extra"}, Verbs: []string{"create"}, Groups: []string{""}, Res: []string{"pods"}, Names: []string{"x"}}}
	last := paths.Step{Technique: paths.SMountSecrets, Text: "mount any Secret of namespace prod"}
	return &Report{
		Tool: "rbac-paths", Version: "test", Schema: 1, Input: `dumps\my cluster.json`,
		Summary:  Summary{Objects: 3, Subjects: 2, Findings: 2, Truncated: true, MaxFindings: 2},
		Warnings: []string{"w1"},
		Findings: []paths.Finding{
			{Subject: paths.Subject{ID: "group/system:serviceaccounts:ci", Kind: "Group", Name: "system:serviceaccounts:ci",
				Members: &paths.Members{Note: "every service account in namespace ci", IDs: []string{"sa/ci/a"}, More: 4}},
				Target: paths.Target{Kind: paths.TSecrets, Namespace: "prod", Resource: "secrets"}, Text: "read Secrets in namespace prod",
				Length: 2, Paths: [][]paths.Step{{step, last}, {step, last}}, MorePaths: true},
			{Subject: paths.Subject{ID: "user/u", Kind: "User", Name: "u"}, Target: paths.Target{Kind: paths.TClusterAdmin}, Text: "cluster-admin",
				Length: 1, Paths: [][]paths.Step{{{Technique: paths.TClusterAdmin, Text: "cluster-admin"}}}},
		},
	}
}

func TestText(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, sampleReport()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"2 findings for 2 subjects. Read 3 objects.",
		"group/system:serviceaccounts:ci (every service account in namespace ci: sa/ci/a and 4 more) reaches read Secrets in namespace prod in 2 steps [secrets]",
		"path 2: group/system:serviceaccounts:ci → RoleBinding prod/deployer → ClusterRole edit → create pods in namespace prod → mount any Secret of namespace prod",
		`rule 2 (aggregated from ClusterRole edit-extra) (verbs: create; apiGroups: ""; resources: pods; resourceNames: x)`,
		"More paths of the same length exist; 2 shown.",
		"user/u reaches cluster-admin in 1 step [cluster-admin]",
		"Output stopped at 2 findings by --max-findings. Not every subject was searched.",
		"  - w1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	empty := &Report{Tool: "rbac-paths", Version: "v", Summary: Summary{Objects: 4}}
	b.Reset()
	Text(&b, empty)
	if !strings.Contains(b.String(), "No escalation paths found. Read 4 objects.") {
		t.Error(b.String())
	}
	empty.Query = "secret/a/b"
	b.Reset()
	Text(&b, empty)
	if !strings.Contains(b.String(), "No subject can reach secret/a/b") || !strings.Contains(b.String(), "who can reach secret/a/b") {
		t.Error(b.String())
	}
}

type failWriter struct{ n int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.n--; f.n < 0 {
		return 0, errors.New("broken pipe")
	}
	return len(p), nil
}

func TestWriteErrors(t *testing.T) {
	for n := 0; n < 3; n++ {
		if err := Text(&failWriter{n: n}, sampleReport()); err == nil {
			t.Errorf("Text after %d writes: no error", n)
		}
	}
	if err := JSON(&failWriter{}, sampleReport()); err == nil {
		t.Error("JSON: no error")
	}
	if err := SARIF(&failWriter{}, sampleReport()); err == nil {
		t.Error("SARIF: no error")
	}
	if err := writeJSON(&bytes.Buffer{}, func() {}); err == nil {
		t.Error("unencodable value: no error")
	}
}

func TestJSONEscapesAndRoundTrips(t *testing.T) {
	r := sampleReport()
	r.Findings[1].Subject.ID = "user/eve\u202e\x7f\U000E0041"
	var b bytes.Buffer
	if err := JSON(&b, r); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(b.String(), "\u202e\x7f\U000E0041") {
		t.Fatalf("raw rune in JSON: %q", b.String())
	}
	var back Report
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Findings[1].Subject.ID != r.Findings[1].Subject.ID {
		t.Fatalf("value changed: %q", back.Findings[1].Subject.ID)
	}
	b.Reset()
	if err := JSON(&b, &Report{}); err != nil || !strings.Contains(b.String(), `"findings": []`) || !strings.Contains(b.String(), `"warnings": []`) {
		t.Fatalf("empty lists: %s", b.String())
	}
}

// TestSARIFShape checks the parts of the SARIF 2.1.0 schema this tool
// writes. The full schema validation is in the proof log.
func TestSARIFShape(t *testing.T) {
	var b bytes.Buffer
	if err := SARIF(&b, sampleReport()); err != nil {
		t.Fatal(err)
	}
	var log map[string]any
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log["version"] != "2.1.0" || !strings.Contains(log["$schema"].(string), "sarif-2.1.0") {
		t.Fatalf("header %v", log)
	}
	run := log["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	rules := driver["rules"].([]any)
	if driver["name"] != "rbac-paths" || len(rules) != len(paths.TargetKinds()) {
		t.Fatalf("driver %v", driver)
	}
	ids := map[string]int{}
	for i, r := range rules {
		m := r.(map[string]any)
		ids[m["id"].(string)] = i
		if m["helpUri"] == "" || m["shortDescription"].(map[string]any)["text"] == "" {
			t.Errorf("rule %v", m)
		}
	}
	results := run["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results %v", results)
	}
	for _, r := range results {
		m := r.(map[string]any)
		id := m["ruleId"].(string)
		if int(m["ruleIndex"].(float64)) != ids[id] || m["level"] != "error" || m["message"].(map[string]any)["text"] == "" {
			t.Errorf("result %v", m)
		}
		loc := m["locations"].([]any)[0].(map[string]any)
		uri := loc["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"]
		if uri != "dumps/my%20cluster.json" {
			t.Errorf("uri %v", uri)
		}
		if len(m["partialFingerprints"].(map[string]any)["rbacPath/v1"].(string)) != 64 {
			t.Errorf("fingerprint %v", m["partialFingerprints"])
		}
	}
	// A live read has no input file, so no physical location.
	r := sampleReport()
	r.Input = ""
	b.Reset()
	SARIF(&b, r)
	if strings.Contains(b.String(), "physicalLocation") {
		t.Error("physical location without an input file")
	}
}

func TestRuleNameAndURI(t *testing.T) {
	if ruleName("cluster-admin") != "ClusterAdmin" || ruleName("pods-exec") != "PodsExec" || ruleName("a--b") != "AB" {
		t.Error("ruleName")
	}
	if fileURI(`C:\x y\#1.json`) != "C%3A/x%20y/%231.json" {
		t.Error(fileURI(`C:\x y\#1.json`))
	}
}

// TestSARIFInvocation checks that a truncated search is marked
// unsuccessful, with a notification that names the limit, and that the
// groups searched for --subject are reported.
func TestSARIFInvocation(t *testing.T) {
	inv := func(r *Report) map[string]any {
		t.Helper()
		var b bytes.Buffer
		if err := SARIF(&b, r); err != nil {
			t.Fatal(err)
		}
		var log map[string]any
		if err := json.Unmarshal(b.Bytes(), &log); err != nil {
			t.Fatal(err)
		}
		return log["runs"].([]any)[0].(map[string]any)["invocations"].([]any)[0].(map[string]any)
	}
	r := sampleReport()
	got := inv(r)
	if got["executionSuccessful"] != false {
		t.Errorf("truncated run marked successful: %v", got)
	}
	notes := got["toolExecutionNotifications"].([]any)
	n := notes[0].(map[string]any)
	if len(notes) != 1 || n["level"] != "error" || n["descriptor"].(map[string]any)["id"] != "max-findings" ||
		!strings.Contains(n["message"].(map[string]any)["text"].(string), "--max-findings 2") {
		t.Errorf("notifications %v", notes)
	}

	r.Summary.Truncated, r.Summary.MaxFindings = false, 0
	r.Summary.Groups = []string{"group/system:authenticated"}
	got = inv(r)
	notes = got["toolExecutionNotifications"].([]any)
	n = notes[0].(map[string]any)
	if got["executionSuccessful"] != true || len(notes) != 1 || n["level"] != "note" ||
		!strings.Contains(n["message"].(map[string]any)["text"].(string), "group/system:authenticated") {
		t.Errorf("invocation %v", got)
	}

	r.Summary.Groups = nil
	got = inv(r)
	if got["executionSuccessful"] != true || got["toolExecutionNotifications"] != nil {
		t.Errorf("complete run %v", got)
	}
}

func TestPlurals(t *testing.T) {
	r := sampleReport()
	r.Findings = r.Findings[1:]
	r.Summary = Summary{Objects: 1, Subjects: 1, Findings: 1, Groups: []string{"group/a", "group/b"}}
	var b bytes.Buffer
	if err := Text(&b, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"1 finding for 1 subject. Read 1 object.",
		"Also searched the groups these subjects are in, whose paths are shown under the group: group/a, group/b.",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
	r.Findings, r.Summary = nil, Summary{Objects: 1}
	b.Reset()
	Text(&b, r)
	if !strings.Contains(b.String(), "No escalation paths found. Read 1 object.") {
		t.Errorf("got:\n%s", b.String())
	}
}
