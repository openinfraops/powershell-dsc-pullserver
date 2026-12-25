package agent_test

import (
	"bytes"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// maxFileLines is the size above which a file of the agent has to be split.
const maxFileLines = 600

// longFiles are the exceptions to maxFileLines, by path from the root of the
// repository. Each one needs its reason in doc/agent/STATUS.md. There is none today.
var longFiles = []string{}

// lowerLayers must not know who uses them.
var lowerLayers = []string{"internal/agent/apply", "internal/agent/mofstore", "internal/agent/report", "internal/agent/dscpm"}

// goSource is one non-test source file.
type goSource struct {
	path    string // from the root of the repository
	dir     string // its package
	imports []string
	lines   int
}

// agentSources parses the imports of every non-test file of the agent.
func agentSources(t *testing.T) []goSource {
	t.Helper()
	root := repoRoot(t)
	var out []goSource
	for _, rel := range agentRoots {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(rel)), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src := loadFile(t, path)
			f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
			if err != nil {
				return err
			}
			name, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			name = filepath.ToSlash(name)
			file := goSource{path: name, dir: name[:strings.LastIndex(name, "/")], lines: bytes.Count(src, []byte("\n"))}
			for _, imp := range f.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					return err
				}
				file.imports = append(file.imports, p)
			}
			out = append(out, file)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", rel, err)
		}
	}
	if len(out) == 0 {
		t.Fatal("no source file found")
	}
	return out
}

// TestArchitectureRules checks the structure of the agent: who may import whom, and
// the size of the files.
func TestArchitectureRules(t *testing.T) {
	graph := map[string][]string{}
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	for _, f := range agentSources(t) {
		for _, imp := range f.imports {
			if forbiddenImport(imp) {
				add("%s imports the server package %s", f.path, imp)
			}
			rel, inside := strings.CutPrefix(imp, module+"/")
			if !inside {
				continue
			}
			if slices.Contains(lowerLayers, f.dir) && (rel == "internal/agent/engine" || rel == "internal/agent/cli") {
				add("%s: a lower layer imports %s", f.path, rel)
			}
			if f.dir == "internal/agent/engine" && rel == "internal/agent/cli" {
				add("%s: engine imports cli", f.path)
			}
			if !slices.Contains(graph[f.dir], rel) {
				graph[f.dir] = append(graph[f.dir], rel)
			}
		}
		if strings.HasPrefix(f.path, "internal/agent/") && f.lines > maxFileLines && !slices.Contains(longFiles, f.path) {
			add("%s has %d lines, the limit is %d", f.path, f.lines, maxFileLines)
		}
	}
	if cycle := findCycle(graph); cycle != nil {
		add("import cycle: %s", strings.Join(cycle, " -> "))
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("architecture rules broken:\n%s", strings.Join(problems, "\n"))
	}
}

// findCycle returns one import cycle of the graph, or nil. The compiler refuses a
// cycle for one platform; the parsed files are those of all platforms together.
func findCycle(graph map[string][]string) []string {
	const inProgress, done = 1, 2
	state := map[string]int{}
	var stack []string
	var visit func(string) []string
	visit = func(node string) []string {
		switch state[node] {
		case done:
			return nil
		case inProgress:
			return append(slices.Clone(stack[slices.Index(stack, node):]), node)
		}
		state[node] = inProgress
		stack = append(stack, node)
		for _, next := range graph[node] {
			if c := visit(next); c != nil {
				return c
			}
		}
		stack = stack[:len(stack)-1]
		state[node] = done
		return nil
	}
	nodes := make([]string, 0, len(graph))
	for n := range graph {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	for _, n := range nodes {
		if c := visit(n); c != nil {
			return c
		}
	}
	return nil
}
