package staticassets

import (
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// versionParam is the query-string key used to carry a content hash on asset
// URLs. Because the value changes whenever the file content changes, the URL is
// unique per version and can safely be cached with "immutable": a new release
// simply references new URLs, so the browser never serves a stale asset and
// never re-validates unchanged ones on every page navigation.
const versionParam = "v"

var (
	mu     sync.RWMutex
	hashes = map[string]string{} // "/web/<relpath>" -> content hash (hex)
)

// Init walks webDir and computes a content hash for every file under it. It is
// called once at startup so the {{asset}} template function can append a
// cache-busting version to asset URLs, and so the static handler can serve them
// as immutable.
//
// The walk uses os.Root so every file is opened relative to webDir: the path
// handed to the walk callback can never escape webDir through a symlink, which
// avoids the time-of-check/time-of-use race behind a symlink swap (a
// root-scoped open resolves the file inside webDir at use time).
func Init(webDir string) error {
	root, err := os.OpenRoot(webDir)
	if err != nil {
		return err
	}
	defer root.Close()

	byPath := map[string]string{}
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		data, err := root.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		byPath["/web/"+filepath.ToSlash(path)] = hex.EncodeToString(sum[:])[:12]
		return nil
	})
	if err != nil {
		return err
	}
	mu.Lock()
	hashes = byPath
	mu.Unlock()
	return nil
}

func hashFor(webPath string) string {
	mu.RLock()
	defer mu.RUnlock()
	return hashes[webPath]
}

// Asset returns webPath with a ?v=<content-hash> cache-buster appended so the
// browser can cache it immutably; the URL changes whenever the content changes.
// When the path is unknown (for example the file is not inside the web dir) it
// is returned unchanged, so {{asset}} degrades gracefully.
//
// Asset deliberately returns a plain string instead of template.URL: the value
// is emitted inside a URL attribute context, and html/template escapes (or
// rejects) any unsafe value there. webPath is always a hard-coded asset path in
// a .tmpl (e.g. {{asset "/web/style.css"}}) and h is a SHA-256 hex prefix, so
// neither is attacker-controlled, but returning an escaped string keeps the
// output XSS-safe even if a path ever became data-driven. Static paths like
// /web/app.js?v=<hash> are emitted unchanged, so asset loading is unaffected.
func Asset(webPath string) string {
	h := hashFor(webPath)
	if h == "" {
		// Unknown path degrades to the plain, trusted URL.
		return webPath
	}
	sep := "?"
	if strings.Contains(webPath, "?") {
		sep = "&"
	}
	return webPath + sep + versionParam + "=" + h
}

// FuncMap returns the template functions used to render cache-busted asset URLs.
func FuncMap() template.FuncMap {
	return template.FuncMap{"asset": Asset}
}

// IsVersioned reports whether the request carried a cache-busting version, in
// which case the asset must be served immutable.
func IsVersioned(r *http.Request) bool {
	return r.URL.Query().Get(versionParam) != ""
}
