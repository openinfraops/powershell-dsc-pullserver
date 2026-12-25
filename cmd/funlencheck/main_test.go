package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mkSource builds a Go source file with a single function spanning exactly
// stmts+2 lines (the `func` line, stmts body lines, and the closing brace).
func mkSource(pkg, funcName string, stmts int) string {
	var b strings.Builder
	b.WriteString("package " + pkg + "\n\n")
	b.WriteString("func " + funcName + "() {\n")
	for i := 0; i < stmts; i++ {
		b.WriteString("\t_ = 0\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// writeFixture writes the given files (relative path -> content) under a fresh
// temp directory and returns that directory.
func writeFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	return dir
}

// openTestRoot opens a root-scoped handle over dir and cleans it up.
func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("open root %s: %v", dir, err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// TestCheckTreeOverLimitFails: a function longer than maxLines is reported.
func TestCheckTreeOverLimitFails(t *testing.T) {
	dir := writeFixture(t, map[string]string{
		"pkg/sample.go": mkSource("main", "Long", 130),
	})
	root := openTestRoot(t, dir)
	violations, err := checkTree(root, map[string]bool{})
	if err != nil {
		t.Fatalf("checkTree: %v", err)
	}
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation, got %d: %v", len(violations), violations)
	}
	if !strings.Contains(violations[0], "pkg/Long") {
		t.Fatalf("violation %q must reference pkg/Long", violations[0])
	}
	if !strings.Contains(violations[0], "> 120") {
		t.Fatalf("violation %q must mention the 120-line limit", violations[0])
	}
}

// TestCheckTreeAtLimitPasses: a function exactly at maxLines is not reported.
func TestCheckTreeAtLimitPasses(t *testing.T) {
	dir := writeFixture(t, map[string]string{
		"pkg/sample.go": mkSource("main", "Exactly120", 118),
	})
	root := openTestRoot(t, dir)
	violations, err := checkTree(root, map[string]bool{})
	if err != nil {
		t.Fatalf("checkTree: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected no violations, got %v", violations)
	}
}

// TestCheckTreeAllowListedPasses: an over-limit function on the allow-list is
// not reported.
func TestCheckTreeAllowListedPasses(t *testing.T) {
	dir := writeFixture(t, map[string]string{
		"pkg/sample.go": mkSource("main", "Allowed", 130),
	})
	root := openTestRoot(t, dir)
	violations, err := checkTree(root, map[string]bool{"pkg/Allowed": true})
	if err != nil {
		t.Fatalf("checkTree: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected no violations for an allow-listed function, got %v", violations)
	}
}

// TestCheckTreeSkipsTestFiles: _test.go files are never measured.
func TestCheckTreeSkipsTestFiles(t *testing.T) {
	// A giant function inside a _test.go file must be ignored.
	dir := writeFixture(t, map[string]string{
		"pkg/sample_test.go": mkSource("main", "AlwaysOver", 500),
	})
	root := openTestRoot(t, dir)
	violations, err := checkTree(root, map[string]bool{})
	if err != nil {
		t.Fatalf("checkTree: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("_test.go files must be skipped, got %v", violations)
	}
}

// TestRootConfinementRefusesEscape: the root-scoped handle refuses a path that
// escapes the scan root (the property the funlencheck walk relies on).
func TestRootConfinementRefusesEscape(t *testing.T) {
	root := openTestRoot(t, t.TempDir())
	// `..` escaping the root must be refused by os.Root.
	if _, err := root.Open("../../outside.txt"); err == nil {
		t.Fatal("os.Root must refuse to open a path that escapes the root")
	}
}
