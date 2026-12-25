package installer

import (
	"os"
	"path/filepath"
	"testing"
)

// recordingAcl is a fake AclHardener that records every call and can be told to
// fail at the verify step (fail-closed).
type recordingAcl struct {
	dirs       []string
	verifyDirs []string
	files      []string
	verifyFile []string
	failVerify bool
}

func (a *recordingAcl) Dir(p string) error       { a.dirs = append(a.dirs, p); return nil }
func (a *recordingAcl) VerifyDir(p string) error { a.verifyDirs = append(a.verifyDirs, p); return nil }
func (a *recordingAcl) File(p string) error      { a.files = append(a.files, p); return nil }
func (a *recordingAcl) VerifyFile(p string) error {
	a.verifyFile = append(a.verifyFile, p)
	if a.failVerify {
		return os.ErrPermission
	}
	return nil
}

// TestEnsureDirsWithAclHardensEveryDir confirms the installer creates each
// protected directory and hardens + verifies it (WP11), and hardens the config
// file when present.
func TestEnsureDirsWithAclHardensEveryDir(t *testing.T) {
	base := t.TempDir()
	cfg := filepath.Join(base, "config.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	opts := Options{
		ProgramDir: filepath.Join(base, "pf"),
		DataDir:    filepath.Join(base, "pd"),
		WorkDir:    filepath.Join(base, "work"),
		LogDir:     filepath.Join(base, "logs"),
		ConfigPath: cfg,
	}
	acl := &recordingAcl{}
	if err := ensureDirsWithAcl(opts, acl); err != nil {
		t.Fatalf("ensureDirsWithAcl: %v", err)
	}
	for _, d := range []string{opts.ProgramDir, opts.DataDir, opts.WorkDir, opts.LogDir} {
		if _, err := os.Stat(d); err != nil {
			t.Fatalf("directory not created: %s", d)
		}
		if !contains(acl.dirs, d) {
			t.Fatalf("ACL Dir not applied to %s", d)
		}
		if !contains(acl.verifyDirs, d) {
			t.Fatalf("ACL VerifyDir not applied to %s", d)
		}
	}
	if !contains(acl.files, cfg) || !contains(acl.verifyFile, cfg) {
		t.Fatalf("config not hardened: files=%v verify=%v", acl.files, acl.verifyFile)
	}
}

// TestEnsureDirsWithAclSkipsEmptyDir confirms an empty directory field is not
// created or hardened (the CLI fills them, but the seam must tolerate gaps).
func TestEnsureDirsWithAclSkipsEmptyDir(t *testing.T) {
	base := t.TempDir()
	opts := Options{ProgramDir: filepath.Join(base, "pf"), ConfigPath: ""}
	acl := &recordingAcl{}
	if err := ensureDirsWithAcl(opts, acl); err != nil {
		t.Fatalf("ensureDirsWithAcl: %v", err)
	}
	for _, d := range []string{opts.DataDir, opts.WorkDir, opts.LogDir} {
		if contains(acl.dirs, d) {
			t.Fatalf("empty dir %q was hardened", d)
		}
	}
	if len(acl.files) != 0 {
		t.Fatalf("no config path means no file hardening, got %v", acl.files)
	}
}

// TestEnsureDirsWithAclFailsClosedOnVerify confirms a failed read-back
// verification aborts install (WP11: fail if the ACL cannot be applied/verified).
func TestEnsureDirsWithAclFailsClosedOnVerify(t *testing.T) {
	base := t.TempDir()
	cfg := filepath.Join(base, "config.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	opts := Options{
		ProgramDir: filepath.Join(base, "pf"),
		DataDir:    filepath.Join(base, "pd"),
		ConfigPath: cfg,
	}
	acl := &recordingAcl{failVerify: true}
	if err := ensureDirsWithAcl(opts, acl); err == nil {
		t.Fatalf("ensureDirsWithAcl must fail when verification fails")
	}
}

// TestEnsureDirsWithAclConfigNotHardenedWhenAbsent confirms a missing config file
// is not passed to the hardener.
func TestEnsureDirsWithAclConfigNotHardenedWhenAbsent(t *testing.T) {
	base := t.TempDir()
	opts := Options{
		ProgramDir: filepath.Join(base, "pf"),
		ConfigPath: filepath.Join(base, "config.json"), // does not exist
	}
	acl := &recordingAcl{}
	if err := ensureDirsWithAcl(opts, acl); err != nil {
		t.Fatalf("ensureDirsWithAcl: %v", err)
	}
	if len(acl.files) != 0 {
		t.Fatalf("absent config must not be hardened, got %v", acl.files)
	}
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
