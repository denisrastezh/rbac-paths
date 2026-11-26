package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestImportBoundary keeps the module standalone: only the standard
// library, its own packages and the one YAML parser. It can never import
// another module's internal packages, or any code it was not reviewed with.
func TestImportBoundary(t *testing.T) {
	const self = "github.com/denisrastezh/rbac-paths"
	allowed := map[string]bool{"go.yaml.in/yaml/v3": true}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "testdata" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			first, _, _ := strings.Cut(p, "/")
			switch {
			case !strings.Contains(first, "."):
				// Standard library.
			case p == self || strings.HasPrefix(p, self+"/"):
			case allowed[p]:
			default:
				t.Errorf("%s imports %s, which is outside the allowed set", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(mod), "module "+self+"\n") {
		t.Fatalf("go.mod does not declare module %s", self)
	}
}
