package staticassets

import (
	"crypto/sha256"
	"encoding/hex"
	"html/template"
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
func Init(webDir string) error {
	byPath := map[string]string{}
	err := filepath.Walk(webDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(webDir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		byPath["/web/"+filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])[:12]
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
func Asset(webPath string) template.URL {
	h := hashFor(webPath)
	if h == "" {
		return template.URL(webPath)
	}
	sep := "?"
	if strings.Contains(webPath, "?") {
		sep = "&"
	}
	return template.URL(webPath + sep + versionParam + "=" + h)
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
