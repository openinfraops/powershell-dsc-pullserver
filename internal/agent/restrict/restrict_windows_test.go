//go:build windows

package restrict

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// TestDirVerifyRoundTrip applies a restrictive ACL to a temp dir and confirms the
// read-back verification passes, then confirms inheritance is off.
func TestDirVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := Dir(dir); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if err := VerifyDir(dir); err != nil {
		t.Fatalf("VerifyDir after Dir: %v", err)
	}
}

// TestFileVerifyRoundTrip applies a restrictive ACL to a temp file and confirms
// the read-back verification passes.
func TestFileVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := File(path); err != nil {
		t.Fatalf("File: %v", err)
	}
	if err := VerifyFile(path); err != nil {
		t.Fatalf("VerifyFile after File: %v", err)
	}
}

// TestVerifyRejectsWorldAccess confirms that granting an unexpected principal
// (World) access is detected by the read-back verification.
func TestVerifyRejectsWorldAccess(t *testing.T) {
	dir := t.TempDir()
	if err := Dir(dir); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	// Re-apply a DACL that also grants Everyone (S-1-1-0) read. This mirrors a
	// drift/scenario we must detect.
	wideSDDL := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)"
	if err := applySDDL(dir, windows.SE_FILE_OBJECT, wideSDDL); err != nil {
		t.Fatalf("apply wide SDDL: %v", err)
	}
	if err := VerifyDir(dir); err == nil {
		t.Fatalf("VerifyDir should reject a World-accessible ACL")
	} else {
		t.Logf("got expected failure: %v", err)
	}
}

// TestVerifyRejectsInheritedACL confirms that a non-protected (inherited) DACL is
// flagged, even if it grants the right principals.
func TestVerifyRejectsInheritedACL(t *testing.T) {
	dir := t.TempDir()
	// An unprotected DACL (no P flag) means inheritance from the parent is on.
	inheritedSDDL := "D:(A;;FA;;;SY)(A;;FA;;;BA)"
	if err := applySDDL(dir, windows.SE_FILE_OBJECT, inheritedSDDL); err != nil {
		t.Fatalf("apply inherited SDDL: %v", err)
	}
	if err := VerifyDir(dir); err == nil {
		t.Fatalf("VerifyDir should reject a non-protected DACL")
	} else {
		t.Logf("got expected failure: %v", err)
	}
}
