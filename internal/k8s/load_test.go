package k8s

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, s string) *Cluster {
	t.Helper()
	c, err := Load(strings.NewReader(s), Limits{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestLoadShapes(t *testing.T) {
	sa := `{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"a","namespace":"n"}}`
	cases := map[string]string{
		"kubectl list":        `{"apiVersion":"v1","kind":"List","items":[` + sa + `]}`,
		"items before kind":   `{"items":[` + sa + `],"kind":"List","metadata":{}}`,
		"single object":       sa,
		"array":               `[` + sa + `]`,
		"stream":              sa + "\n" + `{"kind":"List","items":[]}`,
		"typed list":          `{"kind":"ServiceAccountList","apiVersion":"v1","items":[{"metadata":{"name":"a","namespace":"n"}}]}`,
		"typed list kind end": `{"items":[{"metadata":{"name":"a","namespace":"n"}}],"kind":"ServiceAccountList"}`,
		"null items":          `{"kind":"List","items":null}` + sa,
		"whitespace":          "\n\t " + sa + "\n\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			c := load(t, in)
			if len(c.ServiceAccounts) != 1 || c.ServiceAccounts[0].Meta.Name != "a" || c.ServiceAccounts[0].Meta.Namespace != "n" {
				t.Fatalf("got %+v", c.ServiceAccounts)
			}
		})
	}
}

func TestLoadKinds(t *testing.T) {
	in := `{"kind":"List","items":[
	 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"sa","namespace":"n"},"automountServiceAccountToken":false},
	 {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"r","namespace":"n"},"rules":[{"verbs":["get"],"apiGroups":[""],"resources":["secrets"],"resourceNames":["x"]}]},
	 {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"cr","namespace":"ignored","labels":{"a":"b"}},"aggregationRule":{"clusterRoleSelectors":[{"matchLabels":{"x":"y"}}]}},
	 {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"rb","namespace":"n"},"roleRef":{"kind":"Role","name":"r"},"subjects":[{"kind":"User","name":"u"}]},
	 {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"crb"},"roleRef":{"kind":"ClusterRole","name":"cr"},"subjects":[{"kind":"Group","name":"g"}]},
	 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1","namespace":"n"},"spec":{"serviceAccountName":"sa","automountServiceAccountToken":true},"status":{"phase":"Running"}},
	 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"p2","namespace":"n"},"spec":{"serviceAccount":"old"}},
	 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"p3","namespace":"n"},"spec":{}},
	 {"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":{"k":"dmFsdWU="}},
	 {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c","namespace":"n"}}
	]}`
	c := load(t, in)
	if c.Objects != 10 {
		t.Errorf("objects %d", c.Objects)
	}
	if len(c.ServiceAccounts) != 1 || c.ServiceAccounts[0].AutomountToken == nil || *c.ServiceAccounts[0].AutomountToken {
		t.Errorf("service accounts %+v", c.ServiceAccounts)
	}
	if len(c.Roles) != 2 || c.Roles[0].Rules[0].ResourceNames[0] != "x" {
		t.Fatalf("roles %+v", c.Roles)
	}
	if cr := c.Roles[1]; cr.Meta.Namespace != "" || cr.Aggregation == nil || cr.Meta.Labels["a"] != "b" {
		t.Errorf("cluster role %+v", cr)
	}
	if len(c.Bindings) != 2 || c.Bindings[1].Meta.Namespace != "" || c.Bindings[0].Subjects[0].Name != "u" {
		t.Errorf("bindings %+v", c.Bindings)
	}
	if len(c.Pods) != 3 || c.Pods[0].ServiceAccountName != "sa" || c.Pods[0].AutomountToken == nil || c.Pods[0].Phase != "Running" ||
		c.Pods[1].ServiceAccountName != "old" || c.Pods[2].ServiceAccountName != "default" {
		t.Errorf("pods %+v", c.Pods)
	}
	if len(c.Warnings) != 0 {
		t.Errorf("warnings %v", c.Warnings)
	}
}

func TestLoadSkipsAndWarns(t *testing.T) {
	in := `{"kind":"List","items":[
	 {"apiVersion":"example.com/v1","kind":"Role","metadata":{"name":"fake","namespace":"n"},"rules":[{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}]},
	 {"apiVersion":"apps/v1","kind":"Pod","metadata":{"name":"p","namespace":"n"}},
	 {"kind":"Role","metadata":{"namespace":"n"}},
	 {"kind":"RoleBinding","metadata":{"name":"no-ns"}},
	 {"kind":"ServiceAccount","metadata":{"name":"no-ns"}}
	]}`
	c := load(t, in)
	if len(c.Roles)+len(c.Pods)+len(c.Bindings)+len(c.ServiceAccounts) != 0 {
		t.Fatalf("kept objects it should skip: %+v", c)
	}
	if len(c.Warnings) != 5 {
		t.Fatalf("warnings %v", c.Warnings)
	}
}

func TestLoadWarningCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"kind":"List","items":[`)
	for i := 0; i < 150; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"kind":"Role","metadata":{"name":"x"}}`)
	}
	b.WriteString(`]}`)
	c := load(t, b.String())
	if len(c.Warnings) != maxWarnings+1 || !strings.Contains(c.Warnings[maxWarnings], "50 more warnings") {
		t.Fatalf("got %d warnings, last %q", len(c.Warnings), c.Warnings[len(c.Warnings)-1])
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]string{
		"empty":           ``,
		"spaces":          "   \n",
		"not json":        `hello`,
		"number":          `42`,
		"string":          `"x"`,
		"truncated":       `{"kind":"List","items":[{"kind":"Role"`,
		"bad items":       `{"items":{"a":1}}`,
		"kind not string": `{"kind":1}`,
		"bad item":        `{"items":[1]}`,
		"trailing junk":   `{"kind":"List","items":[]} ]`,
		"bad key":         `{"kind":"List",1:2}`,
		"bad metadata":    `{"kind":"RoleList","items":[],"metadata":5}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			ld := NewLoader(Limits{})
			err := ld.Read(strings.NewReader(in))
			if name == "bad metadata" {
				_, err = ld.ReadList(strings.NewReader(in), KindRole)
			}
			if err == nil {
				t.Fatalf("no error for %q", in)
			}
		})
	}
}

func TestLoadLimits(t *testing.T) {
	big := `{"kind":"List","items":[` + strings.Repeat(`{"kind":"ConfigMap","metadata":{"name":"c","namespace":"n"}},`, 200) + `{"kind":"ConfigMap"}]}`
	if _, err := Load(strings.NewReader(big), Limits{MaxBytes: 1000}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("size: got %v", err)
	}
	if _, err := Load(strings.NewReader(big), Limits{MaxBytes: int64(len(big))}); err != nil {
		t.Errorf("exact size: got %v", err)
	}
	if _, err := Load(strings.NewReader(big), Limits{MaxObjects: 50}); !errors.Is(err, ErrTooManyObjects) {
		t.Errorf("objects: got %v", err)
	}
	// Items without a kind wait for the list kind, and still count.
	typed := `{"items":[` + strings.Repeat(`{"metadata":{"name":"a","namespace":"n"}},`, 20) + `{}],"kind":"ServiceAccountList"}`
	if _, err := Load(strings.NewReader(typed), Limits{MaxObjects: 5}); !errors.Is(err, ErrTooManyObjects) {
		t.Errorf("pending objects: got %v", err)
	}
	// The byte limit counts across reads on one loader.
	ld := NewLoader(Limits{MaxBytes: 150})
	one := `{"kind":"ServiceAccount","metadata":{"name":"a","namespace":"n"}}`
	if err := ld.Read(strings.NewReader(one)); err != nil {
		t.Fatal(err)
	}
	if err := ld.Read(strings.NewReader(one)); err != nil {
		t.Fatal(err)
	}
	if err := ld.Read(strings.NewReader(one)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("cumulative: got %v", err)
	}
}

// errReader fails after its data.
type errReader struct {
	data []byte
	err  error
}

func (e *errReader) Read(p []byte) (int, error) {
	if len(e.data) == 0 {
		return 0, e.err
	}
	n := copy(p, e.data)
	e.data = e.data[n:]
	return n, nil
}

func TestLoadReadError(t *testing.T) {
	boom := errors.New("disk on fire")
	_, err := Load(&errReader{data: []byte(`{"kind":"List","items":[`), err: boom}, Limits{})
	if err == nil || !strings.Contains(err.Error(), "disk on fire") {
		t.Fatalf("got %v", err)
	}
}

func TestReadListContinue(t *testing.T) {
	ld := NewLoader(Limits{})
	next, err := ld.ReadList(strings.NewReader(`{"kind":"RoleList","metadata":{"continue":"abc"},"items":[{"metadata":{"name":"r","namespace":"n"}}]}`), KindRole)
	if err != nil || next != "abc" {
		t.Fatalf("next %q err %v", next, err)
	}
	next, err = ld.ReadList(strings.NewReader(`{"metadata":{},"items":[{"metadata":{"name":"cr"},"rules":[]}]}`), KindClusterRole)
	if err != nil || next != "" {
		t.Fatalf("next %q err %v", next, err)
	}
	c := ld.Cluster()
	if len(c.Roles) != 2 || c.Roles[0].Kind != KindRole || c.Roles[1].Kind != KindClusterRole {
		t.Fatalf("roles %+v", c.Roles)
	}
	if _, err := ld.ReadList(strings.NewReader(`[]`), KindRole); err == nil {
		t.Fatal("an array is not a list response")
	}
	if _, err := ld.ReadList(strings.NewReader(``), KindRole); err == nil {
		t.Fatal("empty list response accepted")
	}
}

// Secret values and pod environment values must never be kept.
func TestLoadDropsSecretValues(t *testing.T) {
	secret := "FICTIONAL-SECRET-VALUE-9999"
	in := fmt.Sprintf(`{"kind":"List","items":[
	 {"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":{"k":%q},"stringData":{"k":%q}},
	 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"n","annotations":{"a":%q}},"spec":{"containers":[{"env":[{"name":"X","value":%q}]}]}},
	 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"sa","namespace":"n","annotations":{"a":%q}},"secrets":[{"name":%q}]}
	]}`, secret, secret, secret, secret, secret, secret)
	c := load(t, in)
	if s := fmt.Sprintf("%#v", c); strings.Contains(s, secret) {
		t.Fatalf("a secret value reached the cluster model: %s", s)
	}
	single := fmt.Sprintf(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":{"k":%q}}`, secret)
	if s := fmt.Sprintf("%#v", load(t, single)); strings.Contains(s, secret) {
		t.Fatalf("a single Secret's value reached the cluster model: %s", s)
	}
}

func TestLoadFixtures(t *testing.T) {
	files, err := filepath.Glob("../../testdata/clusters/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Load(bytes.NewReader(data), Limits{}); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func FuzzLoad(f *testing.F) {
	files, _ := filepath.Glob("../../testdata/clusters/*.json")
	for _, p := range files {
		if data, err := os.ReadFile(p); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte(`{"items":[{"metadata":{"name":"a","namespace":"n"}}],"kind":"PodList"}`))
	f.Add([]byte(`[{"kind":"Role","metadata":{"name":"r","namespace":"n"}}]`))
	f.Add([]byte(`{"kind":"ClusterRole","metadata":{"name":"r"},"aggregationRule":{"clusterRoleSelectors":[{}]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		const limit = 1 << 16
		c, err := Load(bytes.NewReader(data), Limits{MaxBytes: limit, MaxObjects: 500})
		if err != nil {
			return
		}
		if c.Objects > 500 {
			t.Fatalf("object limit passed: %d", c.Objects)
		}
		if len(c.Warnings) > maxWarnings+1 {
			t.Fatalf("warning cap passed: %d", len(c.Warnings))
		}
		for _, r := range c.Roles {
			if r.Meta.Name == "" || (r.Kind == KindRole) == (r.Meta.Namespace == "") {
				t.Fatalf("bad role kept: %+v", r)
			}
		}
		for _, b := range c.Bindings {
			if b.Meta.Name == "" || (b.Kind == KindRoleBinding) == (b.Meta.Namespace == "") {
				t.Fatalf("bad binding kept: %+v", b)
			}
		}
		for _, p := range c.Pods {
			if p.Meta.Name == "" || p.Meta.Namespace == "" || p.ServiceAccountName == "" {
				t.Fatalf("bad pod kept: %+v", p)
			}
		}
		_ = io.Discard
	})
}
