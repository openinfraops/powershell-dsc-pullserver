package scripts

import (
	"bytes"
	"strings"
	"testing"
)

func TestLoadAllScriptsValid(t *testing.T) {
	for _, path := range Names() {
		data, err := Load(path)
		if err != nil {
			t.Fatalf("Load(%q): %v", path, err)
		}
		if len(data) == 0 {
			t.Fatalf("Load(%q): empty", path)
		}
	}
}

func TestLoadUnknown(t *testing.T) {
	if _, err := Load("nope"); err == nil {
		t.Fatalf("Load(unknown) should fail")
	}
}

func TestHashesMatchFiles(t *testing.T) {
	// Every registered script must have an entry in hashes whose value equals the
	// computed SHA-256 of the normalised embedded bytes (BOM stripped, LF).
	for _, s := range All() {
		data, err := content.ReadFile(s.Filename)
		if err != nil {
			t.Fatalf("read %s: %v", s.Filename, err)
		}
		if want, ok := hashes[s.Filename]; !ok {
			t.Fatalf("%s has no registered hash", s.Filename)
		} else if got := hashFor(normalize(data)); got != want {
			t.Fatalf("%s hash = %s, want %s (regenerate the hashes map)", s.Filename, got, want)
		}
	}
}

func TestPermittedArgs(t *testing.T) {
	// A script that takes arguments must declare non-empty allow-listed args. A
	// script that takes no arguments (e.g. get-lcm-settings, new-agent-certificate)
	// legitimately has an empty allow-list.
	for _, s := range All() {
		for _, a := range s.PermittedArgs {
			if a == "" {
				t.Fatalf("script %q has an empty permitted arg", s.Name)
			}
		}
	}
}

func TestScriptContentIsPowerShell(t *testing.T) {
	data, _ := Load("lcm")
	if !strings.HasPrefix(strings.TrimSpace(string(data)), "#") {
		t.Fatalf("lcm.ps1 does not start with a comment")
	}
}

// TestNormalizeStableAcrossLineEndings ensures a script checked out with CRLF
// (git core.autocrlf) and/or a UTF-8 BOM still hashes to the registered value,
// so the integrity check is not tripped by the checkout's line endings. It builds
// the simulated CRLF+BOM input from a normalized LF baseline so it is correct on
// both the Linux job (LF checkout) and the Windows job (CRLF checkout).
func TestNormalizeStableAcrossLineEndings(t *testing.T) {
	raw, err := content.ReadFile("lcm.ps1")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// Baseline is always LF + no BOM regardless of the checkout's line endings.
	lfBase := normalize(raw)
	if hashFor(lfBase) != hashes["lcm.ps1"] {
		t.Fatalf("LF baseline does not match the registered hash")
	}

	// Simulate a Windows checkout: CRLF line endings plus a UTF-8 BOM.
	crlfData := bytes.ReplaceAll(lfBase, []byte("\n"), []byte("\r\n"))
	crlfData = append([]byte{0xEF, 0xBB, 0xBF}, crlfData...)
	if hashFor(normalize(crlfData)) != hashFor(lfBase) {
		t.Fatalf("normalised hash differs between LF and CRLF+BOM input")
	}
	if hashFor(normalize(crlfData)) != hashes["lcm.ps1"] {
		t.Fatalf("normalised CRLF hash does not match the registered hash")
	}
}

// sharedBlocks returns the marked blocks of a script by name.
func sharedBlocks(t *testing.T, file string, text string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for {
		_, rest, ok := strings.Cut(text, "# >>> shared: ")
		if !ok {
			return out
		}
		name, body, _ := strings.Cut(rest, "\n")
		block, tail, ok := strings.Cut(body, "# <<< shared: "+name+"\n")
		if !ok {
			t.Fatalf("%s: block %q is not closed", file, name)
		}
		out[name] = block
		text = tail
	}
}

// TestSharedBlocksAreIdentical: scripts cannot share a file (each one is hashed
// and run on its own), so the functions they share are copied between markers.
func TestSharedBlocksAreIdentical(t *testing.T) {
	need := map[string][]string{
		"apply.ps1":                 {"ascii-json", "resource-list", "status-entry"},
		"report.ps1":                {"ascii-json", "resource-list", "status-entry"},
		"test-state.ps1":            {"ascii-json", "resource-list"},
		"get-lcm-settings.ps1":      {"ascii-json"},
		"lcm.ps1":                   {"ascii-json"},
		"new-agent-certificate.ps1": {"ascii-json"},
	}
	first := map[string]string{}
	owner := map[string]string{}
	for _, s := range All() {
		data, err := content.ReadFile(s.Filename)
		if err != nil {
			t.Fatalf("read %s: %v", s.Filename, err)
		}
		blocks := sharedBlocks(t, s.Filename, string(normalize(data)))
		for _, name := range need[s.Filename] {
			if blocks[name] == "" {
				t.Errorf("%s has no shared block %q", s.Filename, name)
			}
		}
		for name, body := range blocks {
			if prev, ok := first[name]; ok && prev != body {
				t.Errorf("shared block %q differs between %s and %s", name, owner[name], s.Filename)
			}
			first[name], owner[name] = body, s.Filename
		}
	}
}

// TestEveryJSONIsMadeASCII: a script prints either a constant or a JSON text that
// went through ConvertTo-AsciiJson.
func TestEveryJSONIsMadeASCII(t *testing.T) {
	for _, s := range All() {
		data, err := content.ReadFile(s.Filename)
		if err != nil {
			t.Fatal(err)
		}
		printed := 0
		for i, line := range strings.Split(string(normalize(data)), "\n") {
			if strings.ContainsFunc(line, func(r rune) bool { return r > 0x7F }) {
				t.Errorf("%s:%d: not ASCII", s.Filename, i+1)
			}
			if !strings.Contains(line, "Write-Output") {
				continue
			}
			printed++
			if !strings.Contains(line, "Write-Output (ConvertTo-AsciiJson (") && !strings.Contains(line, "Write-Output '{\"Status\":\"OK\"}'") {
				t.Errorf("%s:%d: output that is not made ASCII: %s", s.Filename, i+1, strings.TrimSpace(line))
			}
		}
		if printed == 0 {
			t.Errorf("%s prints nothing with Write-Output", s.Filename)
		}
	}
}
