package staticassets

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitAndAsset(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "app.js"), "console.log('hello')")
	mustWrite(t, filepath.Join(dir, "vendor", "lib.js"), "var x = 1;")
	mustWrite(t, filepath.Join(dir, "vendor", "fonts", "icon.woff"), "binary-font-bytes")

	if err := Init(os.DirFS(dir)); err != nil {
		t.Fatalf("Init: %v", err)
	}

	cases := []string{"/web/app.js", "/web/vendor/lib.js", "/web/vendor/fonts/icon.woff"}
	for _, p := range cases {
		got := string(Asset(p))
		if !strings.Contains(got, "?v=") {
			t.Errorf("Asset(%q) = %q, want a ?v= cache-buster", p, got)
		}
		want := p + "?v=" + hashFor(p)
		if got != want {
			t.Errorf("Asset(%q) = %q, want %q", p, got, want)
		}
	}

	// Unknown path degrades to the plain URL.
	if got := string(Asset("/web/missing.js")); got != "/web/missing.js" {
		t.Errorf("Asset(/web/missing.js) = %q, want unchanged", got)
	}
}

func TestAssetStablePerContent(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "app.js")
	mustWrite(t, p, "console.log('hello')")
	must(t, Init(os.DirFS(dir)))
	first := Asset("/web/app.js")

	// Touching the file must not change the hash (content, not mtime, drives it).
	mustWrite(t, p, "console.log('hello')")
	must(t, Init(os.DirFS(dir)))
	if second := Asset("/web/app.js"); second != first {
		t.Errorf("hash changed for identical content: %q vs %q", first, second)
	}

	// Changing the content changes the URL.
	mustWrite(t, p, "console.log('bye')")
	must(t, Init(os.DirFS(dir)))
	if third := Asset("/web/app.js"); third == first {
		t.Errorf("hash did not change when content changed: %q", third)
	}
}

func TestIsVersioned(t *testing.T) {
	if !IsVersioned(httptest.NewRequest("GET", "/web/app.js?v=abc123", nil)) {
		t.Error("IsVersioned should be true for a ?v= request")
	}
	if IsVersioned(httptest.NewRequest("GET", "/web/app.js", nil)) {
		t.Error("IsVersioned should be false for a plain request")
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
