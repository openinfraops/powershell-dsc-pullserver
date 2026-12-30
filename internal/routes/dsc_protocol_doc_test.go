package routes

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The page of the DSC protocol links each part of the protocol to its tests. This check keeps
// the two together: see protocolPageProblems.

const protocolPage = "doc/dscpull/protocol-implementation.md"

var (
	docTestName   = regexp.MustCompile("`(Test[A-Za-z0-9_]+)`")
	docRequest    = regexp.MustCompile("^`([A-Z]+)` `/PSDSCPullServer\\.svc/([^`]+)`$")
	goTestFunc    = regexp.MustCompile(`(?m)^func (Test\w+)\(\w+ \*testing\.T\)`)
	goDSCRoute    = regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) /PSDSCPullServer\.svc/([^"]+)"`)
	pageTables    = []string{"Operations matrix", "Message headers", "Common URI parameters"}
	routeOfReport = "GET Reports"
)

func TestDSCProtocolDocumentation(t *testing.T) {
	root := filepath.Join("..", "..")
	page, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(protocolPage)))
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("dsc_routes.go")
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]bool{}
	err = filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return err
		}
		content, err := os.ReadFile(path)
		for _, m := range goTestFunc.FindAllStringSubmatch(string(content), -1) {
			tests[m[1]] = true
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range protocolPageProblems(string(page), tests, dscRoutes(string(source))) {
		t.Errorf("%s: %s", protocolPage, problem)
	}
}

// dscRoutes lists the routes of the DSC server in a source file: "POST SendReport".
func dscRoutes(source string) []string {
	var routes []string
	for _, m := range goDSCRoute.FindAllStringSubmatch(source, -1) {
		routes = append(routes, routeName(m[1], m[2]))
	}
	return routes
}

// routeName gives the method and the last part of a route. Two routes have no fixed last part.
func routeName(method, path string) string {
	last := path[strings.LastIndex(path, "/")+1:]
	switch {
	case last == "{reports}", strings.HasPrefix(last, "Reports("):
		return routeOfReport
	case last == path:
		return method + " {node}"
	}
	return method + " " + last
}

// protocolPageProblems checks the tables of the page against the tests and the routes:
//   - a line that is implemented (✅ or ⚠️) has a test;
//   - each test named in the page exists;
//   - each test of the protocol is named in the page;
//   - each route is in the table of the operations;
//   - the three tables are found, and have lines.
func protocolPageProblems(page string, tests map[string]bool, routes []string) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	documented := map[string]bool{}
	for _, title := range pageTables {
		header, rows := pageTable(page, title)
		status, column := indexOf(header, "Status"), indexOf(header, "Tests")
		if status < 0 || column < 0 || len(rows) == 0 {
			add(`the table %q is not found, or has no line, or no column "Status" or "Tests"`, title)
			continue
		}
		for _, row := range rows {
			if len(row) != len(header) {
				add("%s, line %q: %d columns instead of %d", title, row[0], len(row), len(header))
				continue
			}
			label := strings.Trim(row[0], "*`")
			if version := indexOf(header, "Version"); version >= 0 {
				label += " " + row[version]
			}
			names := docTestName.FindAllStringSubmatch(row[column], -1)
			implemented := strings.Contains(row[status], "✅") || strings.Contains(row[status], "⚠")
			if implemented && len(names) == 0 {
				add(`%s is implemented but has no test: add one to the column "Tests"`, label)
			}
			for _, name := range names {
				if !tests[name[1]] {
					add("%s names the test %s, which does not exist: correct the name, or remove it", label, name[1])
				}
			}
			if request := indexOf(header, "HTTP request"); request >= 0 {
				m := docRequest.FindStringSubmatch(row[request])
				if m == nil {
					add("%s: the HTTP request %s is not written like `GET` `/PSDSCPullServer.svc/...`", label, row[request])
				} else if implemented {
					documented[routeName(m[1], m[2])] = true
				}
			}
		}
	}
	if len(routes) == 0 {
		add("no DSC route found in dsc_routes.go: correct the check")
	}
	for _, route := range routes {
		if !documented[route] {
			add("the route %s has no line that is implemented in the operations matrix: add one", route)
		}
	}
	var missing []string
	for name := range tests {
		if strings.HasPrefix(name, "TestDSCProtocol_") && !strings.Contains(page, "`"+name+"`") {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	for _, name := range missing {
		add("the test %s is not named in the page: add it to the line that it proves", name)
	}
	return problems
}

// pageTable returns the first table of a section, without its separator line.
func pageTable(page, title string) (header []string, rows [][]string) {
	_, section, found := strings.Cut(page, "\n## "+title+"\n")
	if !found {
		return nil, nil
	}
	section, _, _ = strings.Cut(section, "\n## ")
	for _, line := range strings.Split(section, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			if header != nil {
				break
			}
			continue
		}
		var cells []string
		for _, cell := range strings.Split(strings.Trim(line, "|"), "|") {
			cells = append(cells, strings.TrimSpace(cell))
		}
		switch {
		case header == nil:
			header = cells
		case strings.Trim(cells[0], "-: ") != "":
			rows = append(rows, cells)
		}
	}
	return header, rows
}

func indexOf(header []string, title string) int {
	for i, cell := range header {
		if cell == title {
			return i
		}
	}
	return -1
}

// The check itself, on a small page.
func TestDSCProtocolDocumentation_FindsTheProblems(t *testing.T) {
	const good = `# Page

## Operations matrix

| Operation | Version | HTTP request | Status | Tests |
|---|---|---|---|---|
| **SendReport** | 2.0 | ` + "`POST` `/PSDSCPullServer.svc/{node}/SendReport`" + ` | ✅ | ` + "`TestDSCProtocol_A`" + ` |
| **GetReports** | 2.0 | ` + "`GET` `/PSDSCPullServer.svc/{node}/Reports(JobId=…)`" + ` | ✅ | ` + "`TestDSCProtocol_A`" + ` |
| **Register** | 2.0 | ` + "`PUT` `/PSDSCPullServer.svc/{node}`" + ` | ✅ | ` + "`TestDSCProtocol_A`" + ` |
| **GetAction** | 1.0 | ` + "`POST` `/PSDSCPullServer.svc/Action(ConfigurationId=…)/GetAction`" + ` | ❌ | — |

## Message headers

| Header | Status | Tests |
|---|---|---|
| ` + "`Checksum`" + ` | ✅ sent | ` + "`TestDSCProtocol_B`" + ` |

## Common URI parameters

| Parameter | Status | Tests |
|---|---|---|
| ` + "`ModuleVersion`" + ` | ⚠️ not empty | ` + "`TestDSCProtocol_B`" + ` |
`
	routes := dscRoutes(`
	mux.HandleFunc("PUT /PSDSCPullServer.svc/{node}", a)
	mux.HandleFunc("POST /PSDSCPullServer.svc/{node}/SendReport", b)
	mux.HandleFunc("GET /PSDSCPullServer.svc/{node}/{reports}", c)`)
	tests := func(names ...string) map[string]bool {
		all := map[string]bool{"TestDSCProtocol_A": true, "TestDSCProtocol_B": true, "TestOther": true}
		for _, name := range names {
			all[name] = true
		}
		return all
	}
	for _, tc := range []struct {
		name     string
		old, new string
		tests    map[string]bool
		routes   []string
		want     string // "" for no problem
	}{
		{"nothing to say", "", "", tests(), routes, ""},
		{"implemented without a test", "✅ sent | `TestDSCProtocol_B`", "✅ sent | —", tests(), routes, "Checksum is implemented but has no test"},
		{"partly implemented without a test", "⚠️ not empty | `TestDSCProtocol_B`", "⚠️ not empty | —", tests(), routes, "ModuleVersion is implemented but has no test"},
		{"unknown test", "✅ sent | `TestDSCProtocol_B`", "✅ sent | `TestDSCProtocol_B`, `TestRenamed`", tests(), routes, "names the test TestRenamed"},
		{"test that is not named", "", "", tests("TestDSCProtocol_New"), routes, "TestDSCProtocol_New is not named"},
		{"route that is not documented", "", "", tests(), append([]string{"POST GetDscAction"}, routes...), "the route POST GetDscAction"},
		{"route that the page says is missing", "SendReport`" + " | ✅", "SendReport`" + " | ❌", tests(), routes, "the route POST SendReport"},
		{"no route", "", "", tests(), nil, "no DSC route found"},
		{"table that was renamed", "## Message headers", "## Headers", tests(), routes, `the table "Message headers"`},
		{"table without a line", "| `ModuleVersion` | ⚠️ not empty | `TestDSCProtocol_B` |\n", "", tests(), routes, `the table "Common URI parameters"`},
		{"column that was renamed", "| Header | Status | Tests |", "| Header | Status | Proof |", tests(), routes, `the table "Message headers"`},
		{"line cut by a pipe", "✅ sent |", "✅ sent | twice |", tests(), routes, "4 columns instead of 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := good
			if tc.old != "" {
				if page = strings.Replace(good, tc.old, tc.new, 1); page == good {
					t.Fatalf("%q is not in the page", tc.old)
				}
			}
			problems := strings.Join(protocolPageProblems(page, tc.tests, tc.routes), "\n")
			if (tc.want == "") != (problems == "") || !strings.Contains(problems, tc.want) {
				t.Errorf("problems = %q, want %q", problems, tc.want)
			}
		})
	}
}
