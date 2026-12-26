package assets

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestOverlayUnset verifies that an empty ui_dir uses the embedded assets and
// reports no override.
func TestOverlayUnset(t *testing.T) {
	f, active := Overlay("")
	if active {
		t.Fatal("Overlay(\"\") reported an active override")
	}
	if f == nil {
		t.Fatal("Overlay(\"\") returned a nil FS")
	}
	// The embedded templates subtree must be reachable.
	if _, err := fs.ReadFile(f, "templates/layout.tmpl"); err != nil {
		t.Fatalf("embedded templates/layout.tmpl not readable: %v", err)
	}
	if _, err := fs.ReadFile(f, "web/style.css"); err != nil {
		t.Fatalf("embedded web/style.css not readable: %v", err)
	}
}

// TestOverlayNonexistentDir verifies that a ui_dir which does not exist (or is
// not a directory) is ignored and no override is reported.
func TestOverlayNonexistentDir(t *testing.T) {
	f, active := Overlay(filepath.Join(t.TempDir(), "does-not-exist"))
	if active {
		t.Fatal("Overlay(non-existent dir) reported an active override")
	}
	if f == nil {
		t.Fatal("Overlay(non-existent dir) returned a nil FS")
	}
	if _, err := fs.ReadFile(f, "templates/layout.tmpl"); err != nil {
		t.Fatalf("embedded templates/layout.tmpl not readable: %v", err)
	}
}

// TestOverlayPrecedence verifies that when ui_dir is set and names a directory,
// a file found there shadows the embedded one, while non-overridden files still
// come from the embed, and the override is reported active.
func TestOverlayPrecedence(t *testing.T) {
	uiDir := t.TempDir()
	templateDir := filepath.Join(uiDir, "templates")
	if err := os.MkdirAll(templateDir, 0o755); err != nil {
		t.Fatalf("mkdir templates: %v", err)
	}
	custom := []byte("{{define \"layout\"}}CUSTOM LAYOUT{{end}}")
	if err := os.WriteFile(filepath.Join(templateDir, "layout.tmpl"), custom, 0o644); err != nil {
		t.Fatalf("write overridden layout: %v", err)
	}

	f, active := Overlay(uiDir)
	if !active {
		t.Fatal("Overlay(uiDir) did not report an active override")
	}

	// The overridden file wins.
	got, err := fs.ReadFile(f, "templates/layout.tmpl")
	if err != nil {
		t.Fatalf("read overridden templates/layout.tmpl: %v", err)
	}
	if string(got) != string(custom) {
		t.Fatalf("overridden layout content = %q, want %q", got, custom)
	}

	// A file not present in the override dir still resolves from the embed.
	if _, err := fs.ReadFile(f, "templates/menu.tmpl"); err != nil {
		t.Fatalf("embedded templates/menu.tmpl not readable through overlay: %v", err)
	}
}

// TestWebAssetsHaveNoInlineScript verifies that no first-party web asset contains
// a script tag. The Content-Security-Policy is script-src 'self', so a script
// injected through generated HTML is blocked by the browser and its handlers
// never run. The vendored libraries are not checked.
func TestWebAssetsHaveNoInlineScript(t *testing.T) {
	checked := 0
	err := fs.WalkDir(FS, "web", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == "web/vendor" {
				return fs.SkipDir
			}
			return nil
		}
		content, err := fs.ReadFile(FS, path)
		if err != nil {
			return err
		}
		checked++
		for i, line := range bytes.Split(content, []byte("\n")) {
			if bytes.Contains(bytes.ToLower(line), []byte("<script")) {
				t.Errorf("%s:%d contains \"<script\": inline scripts are blocked by the CSP, use a delegated handler instead", path, i+1)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk web assets: %v", err)
	}
	if checked == 0 {
		t.Fatal("no web asset was checked")
	}
}
