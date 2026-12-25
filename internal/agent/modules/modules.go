// Package modules installs module zips with zip-slip protection and checksum
// verification (WP7).
package modules

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/names"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/moflib"
)

// maxZipBytes caps the size of a module zip we are willing to expand, to bound
// a malicious or accidental huge archive.
const maxZipBytes = 1 << 30 // 1 GiB

// ErrChecksumMismatch is returned when a module's checksum does not match the
// expected value.
type ErrChecksumMismatch struct {
	Name string
}

func (e *ErrChecksumMismatch) Error() string {
	return fmt.Sprintf("modules: checksum mismatch for %s", e.Name)
}

// Installed describes a successfully installed module.
type Installed struct {
	Name    string
	Version string
	Dir     string
}

// Installer installs module zips into a modules root, guarding against zip-slip
// and verifying the digest.
type Installer struct {
	// Root is the directory under which modules are installed.
	Root string
	// AllowOverwrite permits replacing a version that is already there.
	AllowOverwrite bool
	// ModulePath returns the directories where PowerShell looks for modules. Nil: only
	// Root, unchecked (tests).
	ModulePath func() ([]string, error)
}

// NewInstaller returns an installer rooted at root.
func NewInstaller(root string, allowOverwrite bool) *Installer {
	return &Installer{Root: root, AllowOverwrite: allowOverwrite}
}

// Present reports whether this version of the module is on the node: in its version
// directory, or directly in <root>\<name> (the older layout) with a manifest that has the
// version.
func (in *Installer) Present(name, version string) bool {
	if checkRef(name, version) != nil {
		return false
	}
	for _, root := range in.searchDirs() {
		dir := filepath.Join(root, name)
		if _, ok := findManifest(filepath.Join(dir, version), name); ok {
			return true
		}
		if file, ok := findManifest(dir, name); ok {
			data, err := os.ReadFile(file)
			if m := manifestVersionRe.FindStringSubmatch(moflib.DecodeText(data)); err == nil && m != nil && m[1] == version {
				return true
			}
		}
	}
	return false
}

// checkRef refuses a name or a version that cannot be a directory name: both come from
// the MOF.
func checkRef(name, version string) error {
	if err := names.ModuleName(name); err != nil {
		return fmt.Errorf("modules: unsafe module: %w", err)
	}
	if err := names.ModuleVersion(version); err != nil {
		return fmt.Errorf("modules: unsafe module: %w", err)
	}
	if strings.HasPrefix(version, ".") || strings.HasSuffix(version, ".") {
		return fmt.Errorf("modules: unsafe module version %q", version)
	}
	return nil
}

// manifestVersionRe finds the version in a module manifest.
var manifestVersionRe = regexp.MustCompile(`(?im)^\s*ModuleVersion\s*=\s*["']([^"']+)["']`)

// findManifest returns <name>.psd1 in dir, whatever its case.
func findManifest(dir, name string) (string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(e.Name(), name+".psd1") {
			return filepath.Join(dir, e.Name()), true
		}
	}
	return "", false
}

// Install expands zipBytes into <root>\<name>\<version>, so that several versions live side
// by side. expectedChecksum, when non-empty, must equal the lowercase hex SHA-256 of
// zipBytes. The files are first written beside, then renamed: a failed installation
// leaves nothing that looks installed.
func (in *Installer) Install(name, version string, zipBytes []byte, expectedChecksum string) (Installed, error) {
	if err := checkRef(name, version); err != nil {
		return Installed{}, err
	}
	if expectedChecksum != "" {
		sum := sha256.Sum256(zipBytes)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), expectedChecksum) {
			return Installed{}, &ErrChecksumMismatch{Name: name}
		}
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return Installed{}, fmt.Errorf("modules: open zip for %s: %w", name, err)
	}

	parent := filepath.Join(in.Root, name)
	dest := filepath.Join(parent, version)
	_, statErr := os.Stat(dest)
	exists := statErr == nil
	_, complete := findManifest(dest, name) // without a manifest it is not a module
	if complete && !in.AllowOverwrite {
		return Installed{}, fmt.Errorf("modules: destination %s already exists (set AllowOverwrite to replace)", dest)
	}
	if err := os.MkdirAll(in.Root, 0o700); err != nil {
		return Installed{}, fmt.Errorf("modules: create the modules directory: %w", err)
	}
	// A directory of the modules root, and not of the module: PowerShell reads each
	// directory of the module as a version.
	work, err := os.MkdirTemp(in.Root, ".dsc-agent-")
	if err != nil {
		return Installed{}, fmt.Errorf("modules: create a work directory: %w", err)
	}
	defer os.RemoveAll(work)
	fresh := filepath.Join(work, "new")
	if err := extractZip(zr, fresh, modulePrefix(zr, name, version)); err != nil {
		return Installed{}, err
	}
	if _, ok := findManifest(fresh, name); !ok {
		return Installed{}, fmt.Errorf("modules: the zip of %s has no %s.psd1 at its root", name, name)
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return Installed{}, fmt.Errorf("modules: create parent: %w", err)
	}
	old := filepath.Join(work, "old")
	if exists {
		if err := os.Rename(dest, old); err != nil {
			return Installed{}, fmt.Errorf("modules: replace %s: %w", dest, err)
		}
	}
	if err := os.Rename(fresh, dest); err != nil {
		if exists {
			_ = os.Rename(old, dest) // the previous files are better than none
		}
		return Installed{}, fmt.Errorf("modules: install %s: %w", dest, err)
	}
	return Installed{Name: name, Version: version, Dir: dest}, nil
}

// entryPath is the path of a zip entry with slashes: Compress-Archive of Windows
// PowerShell writes backslashes.
func entryPath(name string) string { return strings.ReplaceAll(name, `\`, "/") }

// modulePrefix returns the directory of the zip that holds the module: none (the zips
// that the server makes, and Publish-DSCModuleAndMof), "<name>/", "<version>/" or
// "<name>/<version>/". A directory counts only when every file is under it.
func modulePrefix(zr *zip.Reader, name, version string) string {
	prefix := ""
	for _, dir := range []string{name, version} {
		all, found := true, false
		next := prefix
		for _, f := range zr.File {
			p := entryPath(f.Name)
			if strings.HasSuffix(p, "/") {
				continue
			}
			n := len(prefix) + len(dir) + 1
			if len(p) <= n || !strings.HasPrefix(p, prefix) || !strings.EqualFold(p[len(prefix):n], dir+"/") {
				all = false
				break
			}
			found, next = true, p[:n]
		}
		if all && found {
			prefix = next
		}
	}
	return prefix
}

// extractZip writes every entry under dest, without prefix, and refuses the paths that
// escape dest (zip-slip).
func extractZip(zr *zip.Reader, dest, prefix string) error {
	destAbs := filepath.Clean(dest)
	guard := func(name string) (string, error) {
		rel := entryPath(name)
		// Absolute paths, drive letters and alternate data streams.
		if strings.HasPrefix(rel, "/") || strings.Contains(rel, ":") {
			return "", fmt.Errorf("modules: unsafe entry path %q", name)
		}
		if len(rel) > len(prefix) && strings.EqualFold(rel[:len(prefix)], prefix) {
			rel = rel[len(prefix):]
		} else if prefix != "" {
			return "", nil // a directory entry above the module
		}
		clean := filepath.Clean(filepath.FromSlash(rel))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("modules: entry escapes destination: %q", name)
		}
		target := filepath.Join(destAbs, clean)
		if !strings.HasPrefix(target, destAbs+string(filepath.Separator)) {
			return "", fmt.Errorf("modules: entry escapes destination: %q", name)
		}
		return target, nil
	}

	for _, f := range zr.File {
		target, err := guard(f.Name)
		if err != nil {
			return err
		}
		if target == "" {
			continue
		}
		if strings.HasSuffix(entryPath(f.Name), "/") {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return fmt.Errorf("modules: mkdir %s: %w", target, err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return fmt.Errorf("modules: parent %s: %w", filepath.Dir(target), err)
		}
		if err := writeEntry(f, target); err != nil {
			return err
		}
	}
	return nil
}

// writeEntry writes a single zip file entry, unzipping it with a bounded size.
func writeEntry(f *zip.File, target string) error {
	// Bound the total size so a zip bomb cannot fill the disk.
	if f.UncompressedSize64 > maxZipBytes {
		return fmt.Errorf("modules: entry %s too large (%d bytes)", f.Name, f.UncompressedSize64)
	}
	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("modules: open entry %s: %w", f.Name, err)
	}
	defer rc.Close()

	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("modules: create %s: %w", target, err)
	}
	defer out.Close()

	// Limit read to maxZipBytes+1 so a truncated/lying header cannot overflow.
	limited := io.LimitReader(rc, maxZipBytes+1)
	n, err := io.Copy(out, limited)
	if err != nil {
		return fmt.Errorf("modules: write %s: %w", target, err)
	}
	if n > maxZipBytes {
		return fmt.Errorf("modules: entry %s expands beyond the size limit", f.Name)
	}
	return nil
}
