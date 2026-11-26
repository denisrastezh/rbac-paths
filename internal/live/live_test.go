package live

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
)

// fakeAPI is a Kubernetes API server stand-in that records every request.
type fakeAPI struct {
	mu       sync.Mutex
	requests []string
	auth     []string
	status   map[string]int
	redirect map[string]string
	repeat   bool
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	code := f.status[r.URL.Path]
	loc := f.redirect[r.URL.Path]
	f.mu.Unlock()
	if loc != "" {
		http.Redirect(w, r, loc, http.StatusFound)
		return
	}
	if code != 0 {
		w.WriteHeader(code)
		fmt.Fprint(w, `{"kind":"Status","message":"denied"}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	cont := r.URL.Query().Get("continue")
	switch r.URL.Path {
	case "/api/v1/serviceaccounts":
		fmt.Fprint(w, `{"kind":"ServiceAccountList","apiVersion":"v1","metadata":{},"items":[{"metadata":{"name":"ci","namespace":"build"}}]}`)
	case "/api/v1/pods":
		fmt.Fprint(w, `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[{"metadata":{"name":"p","namespace":"build"},"spec":{"serviceAccountName":"ci"},"status":{"phase":"Running"}}]}`)
	case "/apis/rbac.authorization.k8s.io/v1/clusterroles":
		if cont == "" || f.repeat {
			fmt.Fprint(w, `{"kind":"ClusterRoleList","metadata":{"continue":"page2"},"items":[{"metadata":{"name":"cluster-admin"},"rules":[{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}]}]}`)
			return
		}
		fmt.Fprint(w, `{"kind":"ClusterRoleList","metadata":{},"items":[{"metadata":{"name":"edit"},"rules":[{"verbs":["create"],"apiGroups":[""],"resources":["pods"]}]}]}`)
	case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
		fmt.Fprint(w, `{"kind":"ClusterRoleBindingList","metadata":{},"items":[{"metadata":{"name":"ci"},"roleRef":{"kind":"ClusterRole","name":"edit"},"subjects":[{"kind":"ServiceAccount","name":"ci","namespace":"build"}]}]}`)
	case "/apis/rbac.authorization.k8s.io/v1/roles", "/apis/rbac.authorization.k8s.io/v1/rolebindings":
		fmt.Fprint(w, `{"metadata":{},"items":[]}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeAPI) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func startAPI(t *testing.T) (*fakeAPI, *httptest.Server) {
	t.Helper()
	api := &fakeAPI{status: map[string]int{}, redirect: map[string]string{}}
	srv := httptest.NewTLSServer(api)
	t.Cleanup(srv.Close)
	return api, srv
}

func caData(srv *httptest.Server) string {
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

func writeKubeconfig(t *testing.T, srv *httptest.Server, user string) string {
	t.Helper()
	if user == "" {
		user = "    token: fake-token-for-tests\n"
	}
	cfg := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: test
clusters:
- name: test
  cluster:
    server: %s
    certificate-authority-data: %s
contexts:
- name: test
  context:
    cluster: test
    user: tester
users:
- name: tester
  user:
%s`, srv.URL, caData(srv), user)
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func readLive(t *testing.T, kubeconfig string) (*k8s.Cluster, []string, error) {
	t.Helper()
	tg, err := Resolve(kubeconfig, "")
	if err != nil {
		return nil, nil, err
	}
	c, err := NewClient(context.Background(), tg)
	if err != nil {
		return nil, nil, err
	}
	ld := k8s.NewLoader(k8s.Limits{})
	w, err := c.Read(context.Background(), ld)
	return ld.Cluster(), append(c.Notice, w...), err
}

func TestLiveSendsOnlyGETs(t *testing.T) {
	api, srv := startAPI(t)
	c, warnings, err := readLive(t, writeKubeconfig(t, srv, ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings %v", warnings)
	}
	if len(c.Roles) != 2 || len(c.Bindings) != 1 || len(c.ServiceAccounts) != 1 || len(c.Pods) != 1 {
		t.Fatalf("cluster %+v", c)
	}
	allowed := map[string]bool{}
	for _, e := range Endpoints {
		allowed[e.Path] = true
	}
	reqs := api.seen()
	if len(reqs) != 7 {
		t.Fatalf("want 7 requests (6 lists, one second page), got %v", reqs)
	}
	for i, r := range reqs {
		method, rest, _ := strings.Cut(r, " ")
		path, _, _ := strings.Cut(rest, "?")
		if method != http.MethodGet || !allowed[path] {
			t.Errorf("request %q is not a GET to an allowed list endpoint", r)
		}
		if api.auth[i] != "Bearer fake-token-for-tests" {
			t.Errorf("request %q had Authorization %q", r, api.auth[i])
		}
	}
}

func TestTransportRefusesEverythingElse(t *testing.T) {
	api, srv := startAPI(t)
	tg, err := Resolve(writeKubeconfig(t, srv, ""), "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	roles := "/apis/rbac.authorization.k8s.io/v1/roles"
	cases := []struct{ method, path, body string }{
		{http.MethodPost, roles, `{}`},
		{http.MethodPut, roles, `{}`},
		{http.MethodPatch, roles, `{}`},
		{http.MethodDelete, roles, ""},
		{http.MethodPost, "/api/v1/namespaces/build/pods/p/exec", ""},
		{http.MethodHead, roles, ""},
		{http.MethodOptions, roles, ""},
		{"CONNECT", roles, ""},
		{"get", roles, ""},
		{http.MethodGet, "/api/v1/secrets", ""},
		{http.MethodGet, "/api/v1/namespaces/build/secrets/db", ""},
		{http.MethodGet, "/api/v1/namespaces/build/pods/p/exec", ""},
		{http.MethodGet, "/api/v1/nodes/n/proxy/run", ""},
		{http.MethodGet, roles + "/../../../../api/v1/secrets", ""},
		{http.MethodGet, roles + "/", ""},
		{http.MethodGet, "/apis/rbac.authorization.k8s.io/v1/namespaces/a/roles", ""},
		{http.MethodGet, "/API/V1/PODS", ""},
		{http.MethodGet, "/api/v1/pods/", ""},
		{http.MethodGet, "", ""},
		{http.MethodGet, roles, `{"a":1}`},
	}
	for _, tc := range cases {
		var body *strings.Reader
		if tc.body != "" {
			body = strings.NewReader(tc.body)
		}
		u := srv.URL + tc.path
		var req *http.Request
		if body != nil {
			req, err = http.NewRequest(tc.method, u, body)
		} else {
			req, err = http.NewRequest(tc.method, u, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.http.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s %s was sent", tc.method, tc.path)
			continue
		}
		if !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s %s: got %v, want ErrNotAllowed", tc.method, tc.path, err)
		}
	}
	if reqs := api.seen(); len(reqs) != 0 {
		t.Fatalf("the server saw refused requests: %v", reqs)
	}
}

func TestLiveStatusHandling(t *testing.T) {
	api, srv := startAPI(t)
	api.status["/api/v1/pods"] = http.StatusForbidden
	c, warnings, err := readLive(t, writeKubeconfig(t, srv, ""))
	if err != nil {
		t.Fatalf("a 403 on pods must only warn: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "/api/v1/pods") || len(c.Pods) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	for path, code := range map[string]int{
		"/apis/rbac.authorization.k8s.io/v1/rolebindings": http.StatusForbidden,
		"/apis/rbac.authorization.k8s.io/v1/roles":        http.StatusUnauthorized,
		"/apis/rbac.authorization.k8s.io/v1/clusterroles": http.StatusInternalServerError,
	} {
		api, srv := startAPI(t)
		api.status[path] = code
		_, _, err := readLive(t, writeKubeconfig(t, srv, ""))
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(code)) {
			t.Errorf("%s %d: got %v", path, code, err)
		}
	}
}

func TestLiveRefusesRedirectsAndLoops(t *testing.T) {
	api, srv := startAPI(t)
	api.redirect["/apis/rbac.authorization.k8s.io/v1/clusterroles"] = "/api/v1/secrets"
	if _, _, err := readLive(t, writeKubeconfig(t, srv, "")); err == nil {
		t.Fatal("a redirect was followed")
	}
	for _, r := range api.seen() {
		if strings.Contains(r, "secrets") {
			t.Fatalf("the redirect target was requested: %s", r)
		}
	}
	api2, srv2 := startAPI(t)
	api2.repeat = true
	if _, _, err := readLive(t, writeKubeconfig(t, srv2, "")); err == nil || !strings.Contains(err.Error(), "continue") {
		t.Fatalf("repeated continue token: %v", err)
	}
}

// TestHelperExecPlugin is not a test. It is the credential plugin that
// TestLiveExecPlugin runs, as kubectl would run aws or gke-gcloud-auth-plugin.
func TestHelperExecPlugin(t *testing.T) {
	if os.Getenv("RBAC_PATHS_HELPER") != "1" {
		t.Skip("helper process")
	}
	info := os.Getenv("KUBERNETES_EXEC_INFO")
	var parsed map[string]any
	if json.Unmarshal([]byte(info), &parsed) != nil || parsed["kind"] != "ExecCredential" {
		fmt.Print("not json")
		os.Exit(0)
	}
	fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"%s"}}`, os.Getenv("RBAC_PATHS_TOKEN"))
	os.Exit(0)
}

func TestLiveExecPlugin(t *testing.T) {
	api, srv := startAPI(t)
	user := fmt.Sprintf(`    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %q
      args: ["-test.run=^TestHelperExecPlugin$"]
      provideClusterInfo: true
      env:
      - name: RBAC_PATHS_HELPER
        value: "1"
      - name: RBAC_PATHS_TOKEN
        value: token-from-plugin
`, os.Args[0])
	if _, _, err := readLive(t, writeKubeconfig(t, srv, user)); err != nil {
		t.Fatal(err)
	}
	if api.auth[0] != "Bearer token-from-plugin" {
		t.Fatalf("Authorization %q", api.auth[0])
	}
	bad := strings.Replace(user, `value: "1"`, `value: "0"`, 1)
	if _, _, err := readLive(t, writeKubeconfig(t, srv, bad)); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Fatalf("plugin printing junk: %v", err)
	}
	missing := "    exec:\n      command: \"/no/such/plugin\"\n"
	if _, _, err := readLive(t, writeKubeconfig(t, srv, missing)); err == nil {
		t.Fatal("a missing plugin did not fail")
	}
	empty := "    exec:\n      apiVersion: client.authentication.k8s.io/v1\n"
	if _, _, err := readLive(t, writeKubeconfig(t, srv, empty)); err == nil {
		t.Fatal("a plugin with no command did not fail")
	}
}

func TestResolve(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good", `current-context: a
clusters: [{name: c, cluster: {server: "https://k.example.invalid", certificate-authority: ca.pem}}]
contexts: [{name: a, context: {cluster: c, user: u}}, {name: b, context: {cluster: missing, user: u}}, {name: d, context: {cluster: c, user: nobody}}]
users: [{name: u, user: {tokenFile: token.txt}}]
`)
	tg, err := Resolve(good, "")
	if err != nil || tg.Context != "a" || tg.Cluster.Server != "https://k.example.invalid" || tg.User.TokenFile != "token.txt" {
		t.Fatalf("resolve: %+v %v", tg, err)
	}
	for name, ctx := range map[string]string{"missing context": "zzz", "missing cluster": "b", "missing user": "d"} {
		if _, err := Resolve(good, ctx); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	bad := map[string]string{
		"no current": `clusters: []`,
		"not yaml":   "{{{",
		"no server":  "current-context: a\nclusters: [{name: c, cluster: {}}]\ncontexts: [{name: a, context: {cluster: c}}]\n",
		"auth provider": "current-context: a\nclusters: [{name: c, cluster: {server: https://x}}]\ncontexts: [{name: a, context: {cluster: c, user: u}}]\n" +
			"users: [{name: u, user: {auth-provider: {name: gcp}}}]\n",
		"basic auth": "current-context: a\nclusters: [{name: c, cluster: {server: https://x}}]\ncontexts: [{name: a, context: {cluster: c, user: u}}]\n" +
			"users: [{name: u, user: {username: a, password: b}}]\n",
	}
	for name, s := range bad {
		if _, err := Resolve(write(name, s), ""); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Resolve(filepath.Join(dir, "nope"), ""); err == nil {
		t.Error("missing file: no error")
	}
	if _, err := Resolve(write("huge", strings.Repeat("#", maxKubeconfigBytes+1)), ""); err == nil {
		t.Error("huge kubeconfig accepted")
	}

	// KUBECONFIG lists several files; missing ones are skipped and the
	// first file that sets a value wins.
	second := write("second", `current-context: b2
clusters: [{name: c2, cluster: {server: "https://second.example.invalid"}}]
contexts: [{name: b2, context: {cluster: c2}}]
`)
	t.Setenv("KUBECONFIG", filepath.Join(dir, "absent")+string(os.PathListSeparator)+second+string(os.PathListSeparator)+good)
	tg, err = Resolve("", "")
	if err != nil || tg.Context != "b2" || tg.Cluster.Server != "https://second.example.invalid" {
		t.Fatalf("KUBECONFIG list: %+v %v", tg, err)
	}
	t.Setenv("KUBECONFIG", "")
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if _, err := Resolve("", ""); err == nil {
		t.Error("no ~/.kube/config: no error")
	}
}

func TestNewClientErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token.txt"), []byte(" file-token \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := Target{Cluster: clusterCfg{Server: "https://k.example.invalid", dir: dir}, User: userCfg{dir: dir}}
	cases := map[string]func(*Target){
		"bad scheme":    func(t *Target) { t.Cluster.Server = "ftp://x" },
		"no host":       func(t *Target) { t.Cluster.Server = "https://" },
		"bad ca base64": func(t *Target) { t.Cluster.CertificateAuthorityData = "!!!" },
		"ca not pem": func(t *Target) {
			t.Cluster.CertificateAuthorityData = base64.StdEncoding.EncodeToString([]byte("nope"))
		},
		"missing ca":    func(t *Target) { t.Cluster.CertificateAuthority = "absent.pem" },
		"missing token": func(t *Target) { t.User.TokenFile = "absent.txt" },
		"bad cert":      func(t *Target) { t.User.ClientCertificateData = base64.StdEncoding.EncodeToString([]byte("x")) },
		"bad cert b64":  func(t *Target) { t.User.ClientCertificateData = "%%%" },
		"bad key b64":   func(t *Target) { t.User.ClientKeyData = "%%%" },
		"bad proxy":     func(t *Target) { t.Cluster.ProxyURL = "http://[::1" },
	}
	for name, mutate := range cases {
		tg := base
		mutate(&tg)
		if _, err := NewClient(context.Background(), &tg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	tg := base
	tg.User.TokenFile = "token.txt"
	tg.Cluster.InsecureSkipTLSVerify = true
	tg.Cluster.ProxyURL = "http://proxy.example.invalid:3128"
	c, err := NewClient(context.Background(), &tg)
	if err != nil || len(c.Notice) != 1 {
		t.Fatalf("insecure notice: %v %v", c, err)
	}
	if c.http.Transport.(*readOnly).token != "file-token" {
		t.Errorf("token file not trimmed")
	}
	tg = base
	tg.Cluster.Server = "http://k.example.invalid"
	if c, err := NewClient(context.Background(), &tg); err != nil || len(c.Notice) != 1 {
		t.Fatalf("plain HTTP notice: %v", err)
	}
}

func TestStatusErrorText(t *testing.T) {
	for code, want := range map[int]string{401: "refused the credentials", 403: "may not list", 500: "answered 500"} {
		if s := (&statusError{path: "/x", code: code}).Error(); !strings.Contains(s, want) {
			t.Errorf("%d: %s", code, s)
		}
	}
}

func TestLimitedBuffer(t *testing.T) {
	var b limitedBuffer
	if _, err := b.Write(make([]byte, maxExecBytes)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("limit not enforced")
	}
}

// The transport sets the token itself, so it must only talk to the
// kubeconfig's server. A redirect, or any request, to another server with an
// allowed path is refused before it is sent (Review 1, L1).
func TestTransportPinsSchemeAndHost(t *testing.T) {
	api, srv := startAPI(t)
	other, srv2 := startAPI(t)
	path := "/apis/rbac.authorization.k8s.io/v1/clusterroles"
	api.redirect[path] = srv2.URL + path
	if _, _, err := readLive(t, writeKubeconfig(t, srv, "")); err == nil {
		t.Fatal("a redirect to another server was followed")
	}
	tg, err := Resolve(writeKubeconfig(t, srv, ""), "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL)
	for _, target := range []string{
		srv2.URL + path,
		"http://" + u.Host + path,
		"https://" + strings.Replace(u.Host, "127.0.0.1", "localhost", 1) + path,
	} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.http.Transport.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s was sent", target)
		} else if !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s: got %v, want ErrNotAllowed", target, err)
		}
	}
	if reqs := other.seen(); len(reqs) != 0 {
		t.Fatalf("the second server saw requests: %v", reqs)
	}
}
