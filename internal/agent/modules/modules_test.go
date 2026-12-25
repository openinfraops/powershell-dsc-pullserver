package modules

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeZip builds an in-memory zip from a set of entries (name -> content).
func makeZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create %q: %v", name, err)
		}
		w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func checksumOf(t *testing.T, b []byte) string {
	t.Helper()
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestInstallNestedModule(t *testing.T) {
	root := t.TempDir()
	in := NewInstaller(root, false)
	zipBytes := makeZip(t, map[string]string{
		"xPSDesiredStateConfiguration/2.0.0/xPSDesiredStateConfiguration.psd1": "# manifest",
		"xPSDesiredStateConfiguration/2.0.0/DSCResources/":                     "",
	})
	inst, err := in.Install("xPSDesiredStateConfiguration", "2.0.0", zipBytes, checksumOf(t, zipBytes))
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if inst.Dir != filepath.Join(root, "xPSDesiredStateConfiguration", "2.0.0") {
		t.Fatalf("Dir = %q", inst.Dir)
	}
	if _, err := os.Stat(filepath.Join(inst.Dir, "xPSDesiredStateConfiguration.psd1")); err != nil {
		t.Fatalf("manifest not extracted: %v", err)
	}
}

func TestChecksumMismatchRejected(t *testing.T) {
	root := t.TempDir()
	in := NewInstaller(root, false)
	zipBytes := makeZip(t, map[string]string{"mod/file.psm1": "content"})
	_, err := in.Install("mod", "1.0", zipBytes, strings.Repeat("0", 64))
	var cm *ErrChecksumMismatch
	if err == nil || !errors.As(err, &cm) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
}

func TestZipSlipRejected(t *testing.T) {
	root := t.TempDir()
	in := NewInstaller(root, false)
	zipBytes := makeZip(t, map[string]string{"../../evil.txt": "pwned"})
	_, err := in.Install("mod", "1.0", zipBytes, "")
	if err == nil {
		t.Fatalf("zip-slip should be rejected")
	}
	if !strings.Contains(err.Error(), "escape") && !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("err = %v", err)
	}
	// The file must not exist outside the root.
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "evil.txt")); err == nil {
		t.Fatalf("escaped file was written")
	}
}

func TestAbsolutePathRejected(t *testing.T) {
	root := t.TempDir()
	in := NewInstaller(root, false)
	zipBytes := makeZip(t, map[string]string{"/etc/passwd": "bad"})
	if _, err := in.Install("mod", "1.0", zipBytes, ""); err == nil {
		t.Fatalf("absolute path should be rejected")
	}
}

func TestOverwriteGuard(t *testing.T) {
	root := t.TempDir()
	zipBytes := makeZip(t, map[string]string{"mod/mod.psd1": "", "mod/file.psm1": "v1"})
	in := NewInstaller(root, false)
	if _, err := in.Install("mod", "1.0", zipBytes, ""); err != nil {
		t.Fatalf("first install: %v", err)
	}
	// Second install without overwrite should be refused.
	zipBytes2 := makeZip(t, map[string]string{"mod/mod.psd1": "", "mod/file.psm1": "v2"})
	if _, err := in.Install("mod", "1.0", zipBytes2, ""); err == nil {
		t.Fatalf("overwrite should be refused when AllowOverwrite=false")
	}
	// With overwrite allowed it succeeds.
	in2 := NewInstaller(root, true)
	if _, err := in2.Install("mod", "1.0", zipBytes2, ""); err != nil {
		t.Fatalf("overwrite install: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(root, "mod", "1.0", "file.psm1"))
	if string(data) != "v2" {
		t.Fatalf("file content = %q, want v2", data)
	}
}

// files lists the files under root, relative and sorted.
func files(t *testing.T, root string) string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, " ")
}

// TestZipLayouts: every layout ends in <name>/<version>. The server stores the files at the
// root of the zip, where "DSCResources" must not be taken for the module.
func TestZipLayouts(t *testing.T) {
	const want = "cChoco/2.6.0.0/DSCResources/r/r.psm1 cChoco/2.6.0.0/cChoco.psd1"
	for name, prefix := range map[string]string{
		"files at the root": "", "name": "cChoco/", "version": "2.6.0.0/", "name and version": "cChoco/2.6.0.0/",
		"other case": "CCHOCO/", "backslashes": `cChoco\2.6.0.0\`,
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			sep := "/"
			if strings.Contains(prefix, `\`) {
				sep = `\`
			}
			zipBytes := makeZip(t, map[string]string{prefix + "cChoco.psd1": "", prefix + strings.Join([]string{"DSCResources", "r", "r.psm1"}, sep): ""})
			if _, err := NewInstaller(root, false).Install("cChoco", "2.6.0.0", zipBytes, ""); err != nil {
				t.Fatal(err)
			}
			if got := files(t, root); got != want {
				t.Fatalf("files = %s\nwant    %s", got, want)
			}
		})
	}
}

// TestTwoVersionsSideBySide: a new version does not touch the previous one.
func TestTwoVersionsSideBySide(t *testing.T) {
	root := t.TempDir()
	in := NewInstaller(root, false)
	for _, v := range []string{"1.0.0", "2.0.0"} {
		if in.Present("M", v) {
			t.Fatalf("%s is present before its installation", v)
		}
		if _, err := in.Install("M", v, makeZip(t, map[string]string{"M.psd1": ""}), ""); err != nil {
			t.Fatal(err)
		}
		if !in.Present("M", v) {
			t.Fatalf("%s is not present after its installation", v)
		}
	}
	if got := files(t, root); got != "M/1.0.0/M.psd1 M/2.0.0/M.psd1" {
		t.Fatalf("files = %s", got)
	}
}

// TestFailedInstallLeavesNothing: no half module that the next run would find present.
func TestFailedInstallLeavesNothing(t *testing.T) {
	for name, entries := range map[string]map[string]string{
		"zip-slip":     {"M.psd1": "", `a\..\..\..\evil.txt`: ""},
		"drive letter": {"M.psd1": "", "C:/evil.txt": ""},
		"no manifest":  {"readme.txt": ""},
	} {
		root := t.TempDir()
		in := NewInstaller(root, false)
		if _, err := in.Install("M", "1.0", makeZip(t, entries), ""); err == nil {
			t.Errorf("%s: no error", name)
		}
		if left, _ := os.ReadDir(root); len(left) != 0 || in.Present("M", "1.0") {
			t.Errorf("%s: something is left: %v", name, left)
		}
	}
	if _, err := NewInstaller(t.TempDir(), false).Install("M", "..", makeZip(t, map[string]string{"M.psd1": ""}), ""); err == nil {
		t.Error("the version .. is accepted")
	}
}

// TestPresentReadsTheOlderLayout: a module directly in <name>, with the version in a
// manifest that Windows PowerShell wrote in UTF-16, in another module directory.
func TestPresentReadsTheOlderLayout(t *testing.T) {
	other := t.TempDir()
	in := NewInstaller(t.TempDir(), false)
	in.ModulePath = func() ([]string, error) { return []string{other}, nil }
	if err := os.MkdirAll(filepath.Join(other, "M"), 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := []byte{0xFF, 0xFE}
	for _, c := range []byte("@{\r\nModuleVersion = '1.2.0'\r\n}") {
		manifest = append(manifest, c, 0)
	}
	if err := os.WriteFile(filepath.Join(other, "M", "m.PSD1"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if !in.Present("M", "1.2.0") || in.Present("M", "1.3.0") {
		t.Fatal("the version of the manifest is not used")
	}
}
