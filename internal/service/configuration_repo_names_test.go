package service

import (
	"encoding/json"
	"os"
	"testing"
)

// TestWriteNodeCompilationContext_CarriesNames verifies that the requested
// configuration names are embedded in the node-context JSON file even when no
// node context is present. This is the mechanism that keeps user-supplied data
// off the PowerShell command line (the compiler reads configuration_names from
// -NodeContextPath instead of -ConfigurationNamesJson).
func TestWriteNodeCompilationContext_CarriesNames(t *testing.T) {
	names := []string{"NodeDefinition", "app-prod"}
	path, err := writeNodeCompilationContext(nil, names)
	if err != nil {
		t.Fatalf("writeNodeCompilationContext: %v", err)
	}
	defer os.Remove(path)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read context file: %v", err)
	}
	var ctx struct {
		ConfigurationNames []string `json:"configuration_names"`
	}
	if err := json.Unmarshal(raw, &ctx); err != nil {
		t.Fatalf("parse context JSON: %v\n%s", err, string(raw))
	}
	if len(ctx.ConfigurationNames) != len(names) {
		t.Fatalf("expected %d configuration names, got %d: %v", len(names), len(ctx.ConfigurationNames), ctx.ConfigurationNames)
	}
	for i, n := range names {
		if ctx.ConfigurationNames[i] != n {
			t.Fatalf("configuration name[%d] = %q, want %q", i, ctx.ConfigurationNames[i], n)
		}
	}
}

// TestWriteNodeCompilationContext_EscapesHostileNames verifies that names
// containing shell/PowerShell metacharacters are preserved as pure JSON data
// (quoted/escaped) rather than being interpreted as commands when the compiler
// parses the file. Because the names are written via json.Marshal and read back
// via ConvertFrom-Json, a hostile value stays a literal string.
func TestWriteNodeCompilationContext_EscapesHostileNames(t *testing.T) {
	hostile := []string{"a; Remove-Item C:\\* -Recurse -Force #", "b\"$(Get-Process)", "c`nNew-Item x", "d&whoami", "e|cmd /c calc"}
	path, err := writeNodeCompilationContext(nil, hostile)
	if err != nil {
		t.Fatalf("writeNodeCompilationContext: %v", err)
	}
	defer os.Remove(path)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read context file: %v", err)
	}
	var ctx struct {
		ConfigurationNames []string `json:"configuration_names"`
	}
	if err := json.Unmarshal(raw, &ctx); err != nil {
		t.Fatalf("parse context JSON: %v\n%s", err, string(raw))
	}
	if len(ctx.ConfigurationNames) != len(hostile) {
		t.Fatalf("expected %d names, got %d", len(hostile), len(ctx.ConfigurationNames))
	}
	for i, want := range hostile {
		if ctx.ConfigurationNames[i] != want {
			t.Fatalf("name[%d] = %q, want %q", i, ctx.ConfigurationNames[i], want)
		}
	}
}
