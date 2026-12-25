package routes

import (
	"mime"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// cdnHostRe matches the public CDN hosts the web console used to load its
// client-side libraries from. The vendoring work must keep them out of the
// templates so the console can run fully offline.
var cdnHostRe = regexp.MustCompile(`(?i)(cdn\.jsdelivr\.net|cdn\.datatables\.net|cdnjs\.cloudflare\.com|cdnjs\.com|code\.jquery\.com|unpkg\.com|fonts\.googleapis\.com|fonts\.gstatic\.com)`)

// vendorPathRe matches a local vendored asset reference in a template, e.g.
// /web/vendor/datatables/jquery.dataTables.min.css.
var vendorPathRe = regexp.MustCompile(`/web/vendor/[^"' >]+`)

// scriptTagRe matches any <script ...> opening tag. RE2 has no lookahead, so
// an inline block is detected by matching the tag and then checking for a src
// attribute instead.
var scriptTagRe = regexp.MustCompile(`(?i)<script[^>]*>`)

// srcAttrRe matches a src attribute inside a <script> tag.
var srcAttrRe = regexp.MustCompile(`(?i)\bsrc\s*=`)

// TestTemplatesNoInlineScript asserts no template carries an inline <script>
// block, so the console keeps working with a script-src of 'self' only.
func TestTemplatesNoInlineScript(t *testing.T) {
	dir := filepath.Join("..", "assets", "templates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read templates dir: %v", err)
	}
	checked := 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".tmpl" {
			continue
		}
		checked++
		content, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		for _, m := range scriptTagRe.FindAll(content, -1) {
			if !srcAttrRe.Match(m) {
				t.Errorf("%s contains an inline <script> block (%s); script-src is 'self' only", e.Name(), m)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no templates checked")
	}
}

// TestVendoredFontMIME verifies the webfont MIME types are registered so the
// locally vendored Font Awesome fonts are served with a font content type
// instead of application/octet-stream.
func TestVendoredFontMIME(t *testing.T) {
	want := map[string]string{
		".woff":  "font/woff",
		".woff2": "font/woff2",
		".ttf":   "font/ttf",
		".otf":   "font/otf",
		".eot":   "application/vnd.ms-fontobject",
	}
	for ext, typ := range want {
		if got := mime.TypeByExtension(ext); got != typ {
			t.Errorf("mime.TypeByExtension(%q) = %q, want %q (init() must register it)", ext, got, typ)
		}
	}
}

// TestTemplatesNoExternalCDN asserts no template references a public CDN host
// anymore, so the console does not depend on an external network at runtime.
func TestTemplatesNoExternalCDN(t *testing.T) {
	dir := filepath.Join("..", "assets", "templates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read templates dir: %v", err)
	}
	checked := 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".tmpl" {
			continue
		}
		checked++
		content, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if m := cdnHostRe.Find(content); m != nil {
			t.Errorf("%s still references a CDN host: %q", e.Name(), m)
		}
	}
	if checked == 0 {
		t.Fatal("no templates checked")
	}
}

// TestTemplatesReferenceExistingVendorAssets asserts every /web/vendor/...
// path referenced by the templates resolves to a real file under web/vendor/.
func TestTemplatesReferenceExistingVendorAssets(t *testing.T) {
	webDir := filepath.Join("..", "assets", "web")
	templates := []string{
		filepath.Join("..", "assets", "templates", "head.tmpl"),
		filepath.Join("..", "assets", "templates", "login.tmpl"),
	}
	seen := map[string]bool{}
	for _, tmpl := range templates {
		content, err := os.ReadFile(tmpl)
		if err != nil {
			t.Fatalf("read %s: %v", tmpl, err)
		}
		for _, m := range vendorPathRe.FindAll(content, -1) {
			path := strings.TrimPrefix(string(m), "/web/") // vendor/...
			clean := filepath.FromSlash(path)
			if seen[clean] {
				continue
			}
			seen[clean] = true
			if _, err := os.Stat(filepath.Join(webDir, clean)); err != nil {
				if os.IsNotExist(err) {
					t.Errorf("template references missing vendor asset: %s", m)
				} else {
					t.Errorf("stat vendor asset %s: %v", m, err)
				}
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("no /web/vendor/ references found in templates")
	}
}

// TestHeadTemplateAntiFlashBackground asserts the shared <head> template paints
// the AdminLTE content background (#f4f6f9) immediately, so a full page
// navigation does not flash the white <body> default before the large AdminLTE
// stylesheet is applied. login.tmpl already sets the same inline background.
func TestHeadTemplateAntiFlashBackground(t *testing.T) {
	content, err := os.ReadFile(filepath.Join("..", "assets", "templates", "head.tmpl"))
	if err != nil {
		t.Fatalf("read head.tmpl: %v", err)
	}
	want := "background-color: #f4f6f9"
	if !strings.Contains(string(content), want) {
		t.Errorf("head.tmpl does not set the AdminLTE background %q inline (white flash on navigation)", want)
	}
	if !strings.Contains(string(content), "html, body") {
		t.Errorf("head.tmpl anti-flash style must target html, body so the canvas is not white before the stylesheet applies")
	}
}

// TestCacheControlForAsset asserts vendored third-party libraries are served
// with a long-lived Cache-Control (so the browser does not re-validate them on
// every page navigation), while the app's own assets keep re-validating on
// each load so a new release never serves stale JS/CSS. A versioned request
// (a template rendered the URL through {{asset}}) is immutable.
func TestCacheControlForAsset(t *testing.T) {
	vendor := cacheControlForAsset("vendor/adminlte/adminlte.min.css", false)
	if !strings.Contains(vendor, "max-age=") {
		t.Errorf("vendor asset cache-control = %q, want a max-age value", vendor)
	}
	if strings.Contains(vendor, "no-cache") {
		t.Errorf("vendor asset cache-control = %q, must not force revalidation", vendor)
	}
	for _, app := range []string{"nodes.js", "style.css", "favicon.svg", "fr-FR.json", "jwt_ajax.js"} {
		if got := cacheControlForAsset(app, false); got != "no-cache, must-revalidate" {
			t.Errorf("app asset %q cache-control = %q, want no-cache, must-revalidate", app, got)
		}
	}
	versioned := cacheControlForAsset("nodes.js", true)
	if !strings.Contains(versioned, "immutable") {
		t.Errorf("versioned asset cache-control = %q, want immutable", versioned)
	}
	if strings.Contains(versioned, "no-cache") {
		t.Errorf("versioned asset cache-control = %q, must not force revalidation", versioned)
	}
}

// TestMenuActiveRenderedServerSide asserts the sidebar no longer hard-codes the
// "active" class on any menu item. Previously menu.tmpl set
// class="nav-link active" on the Dashboard link and a client-side script
// re-derived the correct item after DOMContentLoaded, so navigating between
// pages briefly highlighted Dashboard (a ~half-second flash) before the script
// corrected it. The active state must now be driven by the server-rendered
// {{if eq .ActiveMenu "..."}} conditionals, so the correct item is highlighted
// before the first paint and the client side has nothing to fix.
func TestMenuActiveRenderedServerSide(t *testing.T) {
	content, err := os.ReadFile(filepath.Join("..", "assets", "templates", "menu.tmpl"))
	if err != nil {
		t.Fatalf("read menu.tmpl: %v", err)
	}
	if strings.Contains(string(content), `class="nav-link active"`) {
		t.Errorf("menu.tmpl hard-codes class=\"nav-link active\" (the Dashboard flash); the active class must come from the {{if eq .ActiveMenu ...}} conditional")
	}
	if strings.Contains(string(content), `class="nav-link menu-open"`) {
		t.Errorf("menu.tmpl hard-codes the menu-open class; the open Admin tree must be server-driven via the {{if $admin}} conditional")
	}
	for _, key := range []string{"dashboard", "nodes", "modules", "configuration_model", "errors", "scheduler", "users", "saml_config", "audit", "notifications", "dsc_settings"} {
		if !strings.Contains(string(content), `{{if eq .ActiveMenu "`+key+`"}} active{{end}}`) {
			t.Errorf("menu.tmpl is missing the server-driven active conditional for %q", key)
		}
	}
	// The Admin tree parent must open when one of its children is active.
	if !strings.Contains(string(content), `{{$admin := or (eq .ActiveMenu "users")`) {
		t.Errorf("menu.tmpl is missing the $admin tree-open conditional for the Administration menu")
	}
	if !strings.Contains(string(content), `{{if $admin}} menu-open{{end}}`) {
		t.Errorf("menu.tmpl is missing the {{if $admin}} menu-open class on the Administration parent")
	}
}
