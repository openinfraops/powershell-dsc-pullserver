package moflib

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestModuleRefs(t *testing.T) {
	for name, c := range map[string]struct {
		mof  string
		want []ModuleRef
	}{
		"none":                 {"instance of X\n{\n};\n", nil},
		"every resource":       {"instance of X as $a\r\n{\r\n ModuleName = \"A\";\r\n ModuleVersion = \"1.0\";\r\n};\r\ninstance of X as $b\r\n{\r\n ModuleName = \"A\";\r\n ModuleVersion = \"2.0\";\r\n};", []ModuleRef{{Name: "A", Version: "1.0"}, {Name: "A", Version: "2.0"}}},
		"version first":        {"instance of X as $a\n{\nModuleVersion = \"1.0\";\n ModuleName = \"A\";\n};", []ModuleRef{{Name: "A", Version: "1.0"}}},
		"array in between":     {"instance of X as $a\n{\n ModuleName = \"A\";\n Names = {\n    \"git\"\n};\n ModuleVersion = \"1.0\";\n};", []ModuleRef{{Name: "A", Version: "1.0"}}},
		"no version":           {"instance of X as $a\n{\n ModuleName = \"A\";\n};\ninstance of X as $b\n{\n ModuleVersion = \"1.0\";\n};", []ModuleRef{{Name: "A"}}},
		"dependencies":         {" ModuleName = \"A\";\n RequiredModules = {\"B\", \"C\"};", []ModuleRef{{Name: "A", Dependencies: []string{"B", "C"}}}},
		"text inside a string": {"instance of X as $a\n{\n Contents = \"ModuleName = evil\";\n ModuleName = \"A\";\n};", []ModuleRef{{Name: "A"}}},
	} {
		if got := ModuleRefs([]byte(c.mof)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// TestStandardLibraryOnly: the agent imports this package and must not get server code
// through it.
func TestStandardLibraryOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source: %v", err)
	}
	for _, f := range files {
		src, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range src.Imports {
			if strings.Contains(imp.Path.Value, ".") {
				t.Errorf("%s imports %s", f, imp.Path.Value)
			}
		}
	}
}
