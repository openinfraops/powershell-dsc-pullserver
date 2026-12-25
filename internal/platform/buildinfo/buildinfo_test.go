package buildinfo

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestBuildInfoVersionNonEmpty verifies that the version string is never empty.
func TestBuildInfoVersionNonEmpty(t *testing.T) {
	if Version == "" {
		t.Fatal("buildinfo.Version must be non-empty")
	}
}

// TestBuildInfoVersionMatchesVersionJSON cross-checks buildinfo.Version against
// the single source of truth in build/version.json, so a build that injects a
// version which drifts from the release marker fails the test.
//
// During a normal unit-test run buildinfo.Version is the build-time default "dev"
// (it is only replaced by `-ldflags -X` at release build time), so the equality
// check cannot apply; the cross-check is skipped in that case rather than failing
// the whole `go test ./...` run. When a real version is injected, the test fails
// on any mismatch.
func TestBuildInfoVersionMatchesVersionJSON(t *testing.T) {
	path, err := findVersionJSON()
	if err != nil {
		t.Fatalf("locate build/version.json: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var v struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if v.Version == "" {
		t.Fatalf("%s carries an empty version", path)
	}
	if Version == "dev" {
		// buildinfo.Version was not injected via -ldflags (unit-test build).
		t.Logf("buildinfo.Version is the unset default %q; skipping cross-check (version.json says %q)", Version, v.Version)
		return
	}
	if Version != v.Version {
		t.Fatalf("buildinfo.Version = %q, but build/version.json = %q; they must agree", Version, v.Version)
	}
}

// findVersionJSON resolves build/version.json relative to the test working
// directory (the package dir), walking outward to the repository root.
func findVersionJSON() (string, error) {
	candidates := []string{
		filepath.Join("..", "..", "..", "build", "version.json"),
		filepath.Join("..", "..", "..", "..", "build", "version.json"),
		"build/version.json",
	}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if _, err := os.Stat(abs); err == nil {
			return abs, nil
		}
	}
	return "", os.ErrNotExist
}
