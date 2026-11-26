package main

import (
	"os"
	"strings"
	"testing"

	"github.com/denisrastezh/rbac-paths/internal/cli"
	"github.com/denisrastezh/rbac-paths/internal/paths"
)

// TestReadme keeps the README honest: every rule with its citation, the
// install path, the version and the example output.
func TestReadme(t *testing.T) {
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := strings.ReplaceAll(string(b), "\r\n", "\n")
	for _, tq := range paths.Techniques {
		kind := "step"
		if tq.Target {
			kind = "target"
		}
		row := "| `" + tq.ID + "` | " + kind + " |"
		if !strings.Contains(readme, row) || !strings.Contains(readme, "]("+tq.Source+")") {
			t.Errorf("README rule table misses %s or its source %s", tq.ID, tq.Source)
		}
	}
	if !strings.Contains(readme, "go install github.com/denisrastezh/rbac-paths@latest") {
		t.Error("README install line does not match the module path")
	}
	golden, err := os.ReadFile("testdata/golden/01-ci-runner-to-cluster-admin.txt")
	if err != nil {
		t.Fatal(err)
	}
	example := strings.TrimRight(strings.ReplaceAll(string(golden), "\r\n", "\n"), "\n")
	if !strings.Contains(readme, example) {
		t.Error("README example differs from testdata/golden/01-ci-runner-to-cluster-admin.txt")
	}
	if !strings.Contains(example, "rbac-paths "+cli.Version) {
		t.Error("example version differs from cli.Version")
	}
}
