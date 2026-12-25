// Package agent_test enforces the agent/server import boundary.
//
// The dsc-agent must be a self-contained Windows service. To keep SQLite, SAML,
// schema and web code out of the agent binary, nothing under internal/agent or
// cmd/dsc-agent may import a server package. Only test/agent-e2e (which mounts
// the real server handlers) is allowed to.
package agent_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// forbiddenServerPackages are the server packages the agent must never import.
// This is the list from the dsc-agent build brief (section 3). Sub-packages
// (e.g. internal/api/v1) are covered too.
var forbiddenServerPackages = []string{
	"internal/api",
	"internal/dsc",
	"internal/store",
	"internal/web",
	"internal/routes",
	"internal/app",
	"internal/auth",
	"internal/service",
	"internal/schema",
	"internal/config",
}

// module is the module path used to qualify internal imports.
const module = "github.com/openinfraops/powershell-dsc-pullserver"

// agentRoots are the directory trees (repo-root-relative) that make up the
// agent and must stay free of server imports.
var agentRoots = []string{"internal/agent", "cmd/dsc-agent"}

// repoRoot walks up from the test's working directory until it finds go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not find repo root from %s", dir)
		}
		dir = parent
	}
}

// forbiddenImport reports whether an import path resolves to a forbidden
// server package, either exactly or to a sub-package beneath one. Imports
// outside the module can never be server packages.
func forbiddenImport(importPath string) bool {
	rel := strings.TrimPrefix(importPath, module+"/")
	if rel == importPath {
		return false
	}
	for _, pkg := range forbiddenServerPackages {
		if rel == pkg || strings.HasPrefix(rel, pkg+"/") {
			return true
		}
	}
	return false
}

// TestBoundaryNoServerImports walks every .go file under the agent roots and
// fails when any of them imports a server package.
func TestBoundaryNoServerImports(t *testing.T) {
	root := repoRoot(t)
	var violations []string
	for _, relRoot := range agentRoots {
		abs := filepath.Join(root, filepath.FromSlash(relRoot))
		if _, err := os.Stat(abs); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if filepath.Ext(path) != ".go" {
				return nil
			}
			violations = append(violations, fileImports(loadFile(t, path))...)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", abs, err)
		}
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("the agent must not import server packages:\n%s", strings.Join(violations, "\n"))
	}
}

// TestBoundaryForbiddenDetection proves the checker is red when a server
// package is imported, i.e. the boundary gate is not a no-op.
func TestBoundaryForbiddenDetection(t *testing.T) {
	cases := []struct {
		importPath string
		want       bool
	}{
		{module + "/internal/api", true},
		{module + "/internal/api/v1", true},
		{module + "/internal/dsc", true},
		{module + "/internal/store", true},
		{module + "/internal/routes", true},
		{module + "/internal/agent/version", false},
		{module + "/internal/platform/buildinfo", false},
		{module + "/internal/agent", false},
		{"github.com/mattn/go-isatty", false},
	}
	for _, c := range cases {
		if got := forbiddenImport(c.importPath); got != c.want {
			t.Errorf("forbiddenImport(%q) = %v, want %v", c.importPath, got, c.want)
		}
	}
}

// loadFile reads a source file.
func loadFile(t *testing.T, file string) []byte {
	t.Helper()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	return src
}

// fileImports returns one violation string per forbidden import in src.
func fileImports(src []byte) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", src, parser.ImportsOnly)
	if err != nil {
		// A parse failure here is a build failure anyway; surface it as a
		// violation so the boundary test cannot silently pass on broken code.
		return []string{fmt.Sprintf("parse error: %v", err)}
	}
	var out []string
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			path = strings.Trim(imp.Path.Value, `"`)
		}
		if forbiddenImport(path) {
			out = append(out, fmt.Sprintf("imports forbidden package %s", path))
		}
	}
	return out
}
