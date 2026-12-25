// Command funlencheck is a self-contained CI gate that fails when any named Go
// function spans more than 120 source lines, unless that function is listed in
// the committed allow-list (funlen.allowlist) with a reason. It implements the
// line-based half of the golangci-lint `funlen` linter (the 60-statement rule is
// intentionally not replicated): the F23 target is "none above 120 lines".
//
// It measures the whole function span, from the `func` line through the closing
// brace (inclusive), which is the strictest reasonable definition. Non-test
// source files only. Closures (func literals) are not measured; the F23 work
// targeted named functions, and every closure in the tree is short.
//
// Usage: go run ./cmd/funlencheck [root]
package main

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
)

const maxLines = 120

func main() {
	rootPath := "."
	if len(os.Args) > 1 {
		rootPath = os.Args[1]
	}
	allow := readAllowlist("funlen.allowlist")

	// gosec G703/G122: the repo path comes from a single trusted CLI argument,
	// but hand it to os.Root anyway so every filesystem operation below is
	// confined to that directory. The root-scoped handle prevents a symlink
	// inside the tree from escaping the scan (TOCTOU traversal) and means we
	// never walk or read an attacker-controlled path directly.
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "funlencheck: open root %s: %v\n", rootPath, err)
		os.Exit(1)
	}
	defer root.Close()

	violations, err := checkTree(root, allow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "funlencheck: %v\n", err)
		os.Exit(1)
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		fmt.Fprintf(os.Stderr, "funlencheck: %d function(s) exceed %d lines and are not in funlen.allowlist:\n", len(violations), maxLines)
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, "  "+v)
		}
		fmt.Fprintln(os.Stderr, "Split the function, or (only for functions explicitly out of F23 scope) add it to funlen.allowlist with a reason.")
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "funlencheck: OK, no named function exceeds %d lines.\n", maxLines)
}

// checkTree walks the root-scoped filesystem and returns the list of named
// non-test functions that exceed maxLines and are not allow-listed. It is
// extracted from main so the over-limit / at-limit / allow-list decisions can be
// unit-tested without a subprocess. All filesystem access is confined to root
// (os.Root), so a path escaping the scan root is refused.
func checkTree(root *os.Root, allow map[string]bool) ([]string, error) {
	fset := token.NewFileSet()
	var violations []string
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".gotmp", ".gopath", "vendor", "node_modules", ".git":
				return fs.SkipDir
			}
			return nil
		}
		if path.Ext(p) != ".go" || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		// fs.WalkDir reports root-relative, slash-separated paths already.
		rel := strings.TrimPrefix(p, "./")
		dir := path.Dir(rel)
		src, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, p, src, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				name = "(" + recvTypeName(fd.Recv.List[0].Type) + ")." + name
			}
			key := dir + "/" + name
			startLine := fset.Position(fd.Pos()).Line
			endLine := fset.Position(fd.Body.Rbrace).Line
			lines := endLine - startLine + 1
			if lines > maxLines {
				if _, ok := allow[key]; !ok {
					violations = append(violations,
						fmt.Sprintf("%s: %s (%d lines > %d)", rel, key, lines, maxLines))
				}
			}
		}
		return nil
	})
	return violations, err
}

// recvTypeName returns the (unstarred, unqualified) receiver type name used to
// build the method key, e.g. (*agentsFlow) -> agentsFlow.
func recvTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

// readAllowlist loads the "key: reason" entries from the allow-list file. Lines
// starting with # and blank lines are ignored.
func readAllowlist(allowedPath string) map[string]bool {
	m := map[string]bool{}
	f, err := os.Open(allowedPath)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key := strings.SplitN(line, ":", 2)[0]
		m[strings.TrimSpace(key)] = true
	}
	return m
}
