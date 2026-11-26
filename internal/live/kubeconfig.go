// Package live reads RBAC objects, service accounts and pods from a running
// cluster through the current kubeconfig. It only ever sends GET requests to
// six fixed list endpoints. The transport refuses every other method and
// path, so no code path can write to the cluster.
package live

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	yaml "go.yaml.in/yaml/v3"
)

type kubeconfig struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string     `yaml:"name"`
		Cluster clusterCfg `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		Name string  `yaml:"name"`
		User userCfg `yaml:"user"`
	} `yaml:"users"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	dir string
}

type clusterCfg struct {
	Server                   string `yaml:"server"`
	CertificateAuthority     string `yaml:"certificate-authority"`
	CertificateAuthorityData string `yaml:"certificate-authority-data"`
	InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify"`
	TLSServerName            string `yaml:"tls-server-name"`
	ProxyURL                 string `yaml:"proxy-url"`
	dir                      string
}

type userCfg struct {
	Token                 string   `yaml:"token"`
	TokenFile             string   `yaml:"tokenFile"`
	ClientCertificate     string   `yaml:"client-certificate"`
	ClientCertificateData string   `yaml:"client-certificate-data"`
	ClientKey             string   `yaml:"client-key"`
	ClientKeyData         string   `yaml:"client-key-data"`
	Username              string   `yaml:"username"`
	Password              string   `yaml:"password"`
	Exec                  *execCfg `yaml:"exec"`
	AuthProvider          *struct {
		Name string `yaml:"name"`
	} `yaml:"auth-provider"`
	dir string
}

type execCfg struct {
	APIVersion string   `yaml:"apiVersion"`
	Command    string   `yaml:"command"`
	Args       []string `yaml:"args"`
	Env        []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	} `yaml:"env"`
	ProvideClusterInfo bool `yaml:"provideClusterInfo"`
}

// maxKubeconfigBytes bounds a kubeconfig file. Real ones are a few kB.
const maxKubeconfigBytes = 4 << 20

// Target is one resolved kubeconfig context.
type Target struct {
	Context string
	Cluster clusterCfg
	User    userCfg
}

// kubeconfigPaths returns the files to read: the flag, else every file in
// KUBECONFIG, else ~/.kube/config.
func kubeconfigPaths(flag string) ([]string, error) {
	if flag != "" {
		return []string{flag}, nil
	}
	if env := os.Getenv("KUBECONFIG"); env != "" {
		var out []string
		for _, p := range filepath.SplitList(env) {
			if p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("cannot find the home directory for ~/.kube/config: %w", err)
	}
	return []string{filepath.Join(home, ".kube", "config")}, nil
}

func readKubeconfig(path string) (*kubeconfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read kubeconfig %s: %w", path, err)
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxKubeconfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read kubeconfig %s: %w", path, err)
	}
	if len(buf) > maxKubeconfigBytes {
		return nil, fmt.Errorf("kubeconfig %s is larger than 4 MB", path)
	}
	var kc kubeconfig
	if err := yaml.Unmarshal(buf, &kc); err != nil {
		return nil, fmt.Errorf("kubeconfig %s is not valid YAML: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	kc.dir = filepath.Dir(abs)
	return &kc, nil
}

// Resolve loads the kubeconfig files and picks the context. As kubectl
// does, the first file that sets a value wins.
func Resolve(kubeconfigFlag, contextFlag string) (*Target, error) {
	files, err := kubeconfigPaths(kubeconfigFlag)
	if err != nil {
		return nil, err
	}
	var configs []*kubeconfig
	for _, p := range files {
		kc, err := readKubeconfig(p)
		if err != nil {
			if kubeconfigFlag == "" && len(files) > 1 && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		configs = append(configs, kc)
	}
	name := contextFlag
	for _, kc := range configs {
		if name == "" {
			name = kc.CurrentContext
		}
	}
	if name == "" {
		return nil, errors.New("the kubeconfig has no current context; pass --context")
	}
	var clusterName, userName string
	found := false
	for _, kc := range configs {
		for _, c := range kc.Contexts {
			if c.Name == name && !found {
				clusterName, userName, found = c.Context.Cluster, c.Context.User, true
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("context %q is not in the kubeconfig", name)
	}
	t := &Target{Context: name}
	gotCluster, gotUser := false, false
	for _, kc := range configs {
		for _, c := range kc.Clusters {
			if c.Name == clusterName && !gotCluster {
				t.Cluster, gotCluster = c.Cluster, true
				t.Cluster.dir = kc.dir
			}
		}
		for _, u := range kc.Users {
			if u.Name == userName && !gotUser {
				t.User, gotUser = u.User, true
				t.User.dir = kc.dir
			}
		}
	}
	if !gotCluster {
		return nil, fmt.Errorf("context %q names cluster %q, which is not in the kubeconfig", name, clusterName)
	}
	if t.Cluster.Server == "" {
		return nil, fmt.Errorf("cluster %q has no server", clusterName)
	}
	if userName != "" && !gotUser {
		return nil, fmt.Errorf("context %q names user %q, which is not in the kubeconfig", name, userName)
	}
	if t.User.AuthProvider != nil {
		return nil, fmt.Errorf("user %q uses the auth-provider %q, which rbac-paths does not support; use an exec credential plugin", userName, t.User.AuthProvider.Name)
	}
	if t.User.Username != "" || t.User.Password != "" {
		return nil, fmt.Errorf("user %q uses basic authentication, which rbac-paths does not support", userName)
	}
	return t, nil
}

// fileOrData returns inline base64 data, or the content of a file relative
// to the kubeconfig's directory.
func fileOrData(dir, file, data string) ([]byte, error) {
	if data != "" {
		b, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 data: %w", err)
		}
		return b, nil
	}
	if file == "" {
		return nil, nil
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(dir, file)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", file, err)
	}
	return b, nil
}
