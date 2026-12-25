package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestLayout(t *testing.T) *Layout {
	t.Helper()
	l, err := New(t.TempDir(), "localhost")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return l
}

func TestLayoutPaths(t *testing.T) {
	sep := string(os.PathSeparator)
	l := newTestLayout(t)
	if got := l.TmpDir(); got != l.Root()+sep+"tmp" {
		t.Fatalf("TmpDir = %q", got)
	}
	cfg, err := l.ConfigDir("web")
	if err != nil {
		t.Fatalf("ConfigDir: %v", err)
	}
	if cfg != l.Root()+sep+"configs"+sep+"web" {
		t.Fatalf("ConfigDir = %q", cfg)
	}
	ver, err := l.VersionDir("web", "abc")
	if err != nil {
		t.Fatalf("VersionDir: %v", err)
	}
	if ver != cfg+sep+"abc" {
		t.Fatalf("VersionDir = %q", ver)
	}
	mof, err := l.MOFPath("web", "abc")
	if err != nil {
		t.Fatalf("MOFPath: %v", err)
	}
	if mof != ver+sep+"localhost.mof" {
		t.Fatalf("MOFPath = %q, want %s", mof, ver+sep+"localhost.mof")
	}
	meta, err := l.MetaPath("web", "abc")
	if err != nil {
		t.Fatalf("MetaPath: %v", err)
	}
	if meta != ver+sep+"meta.json" {
		t.Fatalf("MetaPath = %q, want %s", meta, ver+sep+"meta.json")
	}
	run, err := l.RunDir("11111111-1111-1111-1111-111111111111")
	if err != nil {
		t.Fatalf("RunDir: %v", err)
	}
	if run != l.Root()+sep+"run"+sep+"11111111-1111-1111-1111-111111111111" {
		t.Fatalf("RunDir = %q", run)
	}
	runMof, _ := l.RunMOF("11111111-1111-1111-1111-111111111111")
	if runMof != run+sep+"localhost.mof" {
		t.Fatalf("RunMOF = %q", runMof)
	}
	if got := l.ModuleCacheDir(); got != l.Root()+sep+"modules"+sep+"cache" {
		t.Fatalf("ModuleCacheDir = %q", got)
	}
	if l.TargetMOFName() != "localhost.mof" {
		t.Fatalf("TargetMOFName = %q", l.TargetMOFName())
	}
}

// TestLayoutRejectsUnsafeComponents ensures a hostile name/checksum cannot become
// a path component.
func TestLayoutRejectsUnsafeComponents(t *testing.T) {
	l := newTestLayout(t)
	hostile := []string{"../../etc", "web'", "CON", "a b", "web.", "..", ".", strings.Repeat("a", 129)}
	for _, name := range hostile {
		if _, err := l.ConfigDir(name); err == nil {
			t.Errorf("ConfigDir(%q) = nil, want error", name)
		}
		if _, err := l.MOFPath(name, "abc"); err == nil {
			t.Errorf("MOFPath(name=%q) = nil, want error", name)
		}
		if _, err := l.MetaPath(name, "abc"); err == nil {
			t.Errorf("MetaPath(name=%q) = nil, want error", name)
		}
	}
	for _, cs := range []string{"..", "a b", "a&b", "a?b", "a=b", "../../etc"} {
		if _, err := l.VersionDir("web", cs); err == nil {
			t.Errorf("VersionDir(checksum=%q) = nil, want error", cs)
		}
		if _, err := l.MetaPath("web", cs); err == nil {
			t.Errorf("MetaPath(checksum=%q) = nil, want error", cs)
		}
	}
	if _, err := l.RunDir("not-a-guid"); err == nil {
		t.Errorf("RunDir(not-a-guid) = nil, want error")
	}
}

func TestNewValidatesRootAndTarget(t *testing.T) {
	if _, err := New("", "h"); err == nil {
		t.Errorf("New(empty root) = nil, want error")
	}
	if _, err := New(t.TempDir(), ""); err == nil {
		t.Errorf("New(empty target) = nil, want error")
	}
}

func TestGuardNoopCreatesDir(t *testing.T) {
	g := NewGuard(GuardOptions{Verify: true})
	dir := filepath.Join(t.TempDir(), "sub")
	if err := g.Ensure(dir); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
}
