// Package assets embeds the web UI assets (templates and static files) so the
// binary no longer depends on templates/ and web/ directories next to the
// executable. A configured ui_dir can overlay these assets for customization.
package assets

import (
	"embed"
	"io/fs"
	"os"
)

//go:embed templates web
var FS embed.FS

// Overlay returns the embedded asset tree, optionally overlaid by a ui_dir
// directory on disk (files found there take precedence). The second return
// value reports whether an override was actually applied (uiDir was set and
// named a directory). If uiDir is empty or does not name a directory, the
// compiled-in assets are used unchanged and the boolean is false. The returned
// fs.FS is rooted at the asset tree (it contains "templates/" and "web/"), so
// callers use fs.Sub to obtain the templates or web subtree.
func Overlay(uiDir string) (fs.FS, bool) {
	if uiDir != "" {
		if st, err := os.Stat(uiDir); err == nil && st.IsDir() {
			return &overlayFS{primary: FS, override: os.DirFS(uiDir)}, true
		}
	}
	return FS, false
}

// overlayFS resolves a path against the override directory first, then against
// the embedded assets, so an operator-supplied ui_dir can replace any asset.
type overlayFS struct {
	primary  fs.FS
	override fs.FS
}

func (o *overlayFS) Open(name string) (fs.File, error) {
	if o.override != nil {
		if f, err := o.override.Open(name); err == nil {
			return f, nil
		}
	}
	return o.primary.Open(name)
}
