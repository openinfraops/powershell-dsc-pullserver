package config

import (
	"os"
	"strings"
	"testing"
)

// TestReadmeConfigExampleIsValid: the example an administrator copies from the
// README is accepted by the strict parser.
func TestReadmeConfigExampleIsValid(t *testing.T) {
	data, err := os.ReadFile("../../../doc/agent/README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(strings.ReplaceAll(string(data), "\r\n", "\n"), "```json\n")
	if !ok {
		t.Fatal("the README has no JSON example")
	}
	example, _, _ := strings.Cut(rest, "```")
	cfg, err := Parse([]byte(example))
	if err != nil {
		t.Fatalf("the README example is refused: %v", err)
	}
	if want := Default().Policy; cfg.Policy != want {
		t.Fatalf("the README example policy %+v is not the default %+v", cfg.Policy, want)
	}
}

// TestParseAcceptsBOM: Windows editors, and Set-Content -Encoding UTF8 of Windows
// PowerShell, put a byte-order mark in front of the file. Only one is accepted.
func TestParseAcceptsBOM(t *testing.T) {
	bom := "\xEF\xBB\xBF"
	if _, err := Parse([]byte(bom + validJSON())); err != nil {
		t.Fatalf("one byte-order mark: %v", err)
	}
	if _, err := Parse([]byte(bom + bom + validJSON())); err == nil {
		t.Fatal("two byte-order marks must be refused")
	}
}
