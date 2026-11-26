package live

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
)

// Endpoint is one list call live mode makes.
type Endpoint struct {
	Kind string
	Path string
	// Required endpoints stop the run on 403. The others only add detail, so
	// a 403 there becomes a warning.
	Required bool
}

// Endpoints is every request live mode can send. Nothing else is allowed.
var Endpoints = []Endpoint{
	{k8s.KindClusterRole, "/apis/rbac.authorization.k8s.io/v1/clusterroles", true},
	{k8s.KindClusterRoleBinding, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", true},
	{k8s.KindRole, "/apis/rbac.authorization.k8s.io/v1/roles", true},
	{k8s.KindRoleBinding, "/apis/rbac.authorization.k8s.io/v1/rolebindings", true},
	{k8s.KindServiceAccount, "/api/v1/serviceaccounts", false},
	{k8s.KindPod, "/api/v1/pods", false},
}

// ErrNotAllowed is returned by the transport for any request that is not a
// GET to one of Endpoints.
var ErrNotAllowed = errors.New("rbac-paths only sends GET requests to the RBAC, service account and pod list endpoints of the kubeconfig's server")

const (
	pageSize     = 500
	maxPages     = 10_000
	execTimeout  = 2 * time.Minute
	maxExecBytes = 1 << 20
	userAgent    = "rbac-paths"
)

// readOnly wraps a transport and refuses every request that is not a GET to
// an allowed path under the server's base path, on the server's own scheme
// and host. It sets the token itself, so it must never send a request
// anywhere else.
type readOnly struct {
	scheme  string
	host    string
	base    string
	next    http.RoundTripper
	token   string
	allowed map[string]bool
}

func (t *readOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.URL.Scheme != t.scheme || req.URL.Host != t.host ||
		!t.allowed[strings.TrimPrefix(req.URL.Path, t.base)] || req.Body != nil && req.Body != http.NoBody {
		return nil, ErrNotAllowed
	}
	req = req.Clone(req.Context())
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	return t.next.RoundTrip(req)
}

// Client lists objects from one cluster.
type Client struct {
	base   *url.URL
	http   *http.Client
	Notice []string
}

// execCredential is the output of a client-go credential plugin
// (https://kubernetes.io/docs/reference/access-authn-authz/authentication/#client-go-credential-plugins).
type execCredential struct {
	Status struct {
		Token                 string `json:"token"`
		ClientCertificateData string `json:"clientCertificateData"`
		ClientKeyData         string `json:"clientKeyData"`
	} `json:"status"`
}

type limitedBuffer struct {
	bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxExecBytes {
		return 0, errors.New("credential plugin output is larger than 1 MB")
	}
	return b.Buffer.Write(p)
}

// runExec runs the kubeconfig's credential plugin, as kubectl does.
func runExec(ctx context.Context, e *execCfg, c *clusterCfg) (*execCredential, error) {
	if e.Command == "" {
		return nil, errors.New("the exec credential plugin has no command")
	}
	apiVersion := e.APIVersion
	if apiVersion == "" {
		apiVersion = "client.authentication.k8s.io/v1"
	}
	info := map[string]any{"apiVersion": apiVersion, "kind": "ExecCredential", "spec": map[string]any{"interactive": false}}
	if e.ProvideClusterInfo {
		info["spec"] = map[string]any{"interactive": false, "cluster": map[string]any{
			"server": c.Server, "tls-server-name": c.TLSServerName,
			"certificate-authority-data": c.CertificateAuthorityData, "insecure-skip-tls-verify": c.InsecureSkipTLSVerify,
		}}
	}
	infoJSON, err := json.Marshal(info)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.Command, e.Args...)
	cmd.Env = append(os.Environ(), "KUBERNETES_EXEC_INFO="+string(infoJSON))
	for _, kv := range e.Env {
		cmd.Env = append(cmd.Env, kv.Name+"="+kv.Value)
	}
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("the exec credential plugin %s failed: %w", e.Command, err)
	}
	var cred execCredential
	if err := json.Unmarshal(out.Bytes(), &cred); err != nil {
		return nil, fmt.Errorf("the exec credential plugin %s printed invalid JSON: %w", e.Command, err)
	}
	return &cred, nil
}

// NewClient builds a read-only client for the target.
func NewClient(ctx context.Context, t *Target) (*Client, error) {
	base, err := url.Parse(t.Cluster.Server)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" {
		return nil, fmt.Errorf("cluster server %q is not an http or https URL", t.Cluster.Server)
	}
	c := &Client{base: base}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.Cluster.TLSServerName}
	ca, err := fileOrData(t.Cluster.dir, t.Cluster.CertificateAuthority, t.Cluster.CertificateAuthorityData)
	if err != nil {
		return nil, fmt.Errorf("certificate authority: %w", err)
	}
	if ca != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("certificate authority: no PEM certificate found")
		}
		tlsCfg.RootCAs = pool
	}
	if t.Cluster.InsecureSkipTLSVerify {
		tlsCfg.InsecureSkipVerify = true
		c.Notice = append(c.Notice, "the kubeconfig sets insecure-skip-tls-verify, so the server certificate is not checked")
	}
	if base.Scheme == "http" {
		c.Notice = append(c.Notice, "the cluster server uses plain HTTP, so credentials and objects travel unencrypted")
	}

	token := t.User.Token
	if token == "" && t.User.TokenFile != "" {
		b, err := fileOrData(t.User.dir, t.User.TokenFile, "")
		if err != nil {
			return nil, fmt.Errorf("token file: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	certPEM, err := fileOrData(t.User.dir, t.User.ClientCertificate, t.User.ClientCertificateData)
	if err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	keyPEM, err := fileOrData(t.User.dir, t.User.ClientKey, t.User.ClientKeyData)
	if err != nil {
		return nil, fmt.Errorf("client key: %w", err)
	}
	if t.User.Exec != nil {
		cred, err := runExec(ctx, t.User.Exec, &t.Cluster)
		if err != nil {
			return nil, err
		}
		if cred.Status.Token != "" {
			token = cred.Status.Token
		}
		if cred.Status.ClientCertificateData != "" {
			certPEM, keyPEM = []byte(cred.Status.ClientCertificateData), []byte(cred.Status.ClientKeyData)
		}
	}
	if certPEM != nil || keyPEM != nil {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("client certificate and key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}

	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 15 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	if t.Cluster.ProxyURL != "" {
		p, err := url.Parse(t.Cluster.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("proxy-url: %w", err)
		}
		tr.Proxy = http.ProxyURL(p)
	}
	allowed := map[string]bool{}
	for _, e := range Endpoints {
		allowed[e.Path] = true
	}
	basePath := strings.TrimSuffix(base.Path, "/")
	c.http = &http.Client{
		Transport: &readOnly{scheme: base.Scheme, host: base.Host, base: basePath, next: tr, token: token, allowed: allowed},
		Timeout:   5 * time.Minute,
		// A redirect could point at another host or path. Refuse it.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

// Read lists every endpoint into the loader and returns warnings for
// optional endpoints the identity may not read.
func (c *Client) Read(ctx context.Context, ld *k8s.Loader) ([]string, error) {
	var warnings []string
	for _, e := range Endpoints {
		err := c.list(ctx, e, ld)
		var se *statusError
		if errors.As(err, &se) && se.code == http.StatusForbidden && !e.Required {
			warnings = append(warnings, fmt.Sprintf("cannot list %s (403); paths that need them may be missing", e.Path))
			continue
		}
		if err != nil {
			return warnings, err
		}
	}
	return warnings, nil
}

type statusError struct {
	path string
	code int
}

func (e *statusError) Error() string {
	switch e.code {
	case http.StatusUnauthorized:
		return fmt.Sprintf("the API server refused the credentials for %s (401)", e.path)
	case http.StatusForbidden:
		return fmt.Sprintf("the current identity may not list %s (403); rbac-paths needs get and list on roles, clusterroles, rolebindings and clusterrolebindings", e.path)
	}
	return fmt.Sprintf("GET %s answered %d", e.path, e.code)
}

func (c *Client) list(ctx context.Context, e Endpoint, ld *k8s.Loader) error {
	cont := ""
	seen := map[string]bool{}
	for page := 0; page < maxPages; page++ {
		u := *c.base
		u.Path = strings.TrimSuffix(c.base.Path, "/") + e.Path
		q := url.Values{"limit": {fmt.Sprint(pageSize)}}
		if cont != "" {
			q.Set("continue", cont)
		}
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", userAgent)
		resp, err := c.http.Do(req)
		if err != nil {
			return fmt.Errorf("GET %s: %w", e.Path, err)
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			return &statusError{path: e.Path, code: resp.StatusCode}
		}
		next, err := ld.ReadList(resp.Body, e.Kind)
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("GET %s: %w", e.Path, err)
		}
		if next == "" {
			return nil
		}
		if seen[next] {
			return fmt.Errorf("GET %s: the server repeated a continue token", e.Path)
		}
		seen[next] = true
		cont = next
	}
	return fmt.Errorf("GET %s: more than %d pages", e.Path, maxPages)
}
