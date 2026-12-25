package service

import "testing"

// TestIsNewerVersion covers the ordering used to decide whether an update is
// available. The running build is compared against the latest published release
// tag, so a build that is already newer than the newest tag (e.g. this 1.16.0
// build while the latest tag is v1.15.1) must NOT report an update. A release
// candidate orders between an earlier candidate and the final release: a server
// running a candidate is told the final release exists, but a server on the
// final release (or a later candidate) is never offered an older one.
func TestIsNewerVersion(t *testing.T) {
	tests := []struct {
		name    string
		tag     string
		current string
		want    bool
	}{
		{name: "current ahead of latest (no update)", tag: "v1.15.1", current: "1.16.0", want: false},
		{name: "latest ahead of current (update)", tag: "v1.16.0", current: "1.15.1", want: true},
		{name: "equal versions (no update)", tag: "v1.16.0", current: "1.16.0", want: false},
		{name: "numeric ordering not lexicographic", tag: "v1.16.0", current: "1.9.0", want: true},
		{name: "patch bump", tag: "v1.16.1", current: "1.16.0", want: true},
		{name: "current carries v prefix", tag: "v1.16.0", current: "v1.15.1", want: true},
		{name: "uppercase V prefix", tag: "V1.16.0", current: "1.15.1", want: true},
		{name: "candidate not newer than final", tag: "v1.16.0-rc.1", current: "1.16.0", want: false},
		{name: "build metadata stripped equal", tag: "v1.16.0+build7", current: "1.16.0", want: false},

		// Release candidate ordering (rc1 < rc2 < final).
		{name: "candidate rc1 not newer than rc2", tag: "v2.0.0-rc1", current: "v2.0.0-rc2", want: false},
		{name: "candidate rc2 newer than rc1", tag: "v2.0.0-rc2", current: "v2.0.0-rc1", want: true},
		{name: "candidate rc2 not newer than final", tag: "v2.0.0-rc2", current: "2.0.0", want: false},
		{name: "final newer than candidate rc2", tag: "v2.0.0", current: "v2.0.0-rc2", want: true},
		{name: "equal candidates not newer", tag: "2.0.0-rc1", current: "2.0.0-rc1", want: false},
		{name: "minor to rc1 upgrade", tag: "2.0.0-rc1", current: "1.16.0", want: true},

		// Unparseable values never report an update.
		{name: "dev tag never newer", tag: "dev", current: "1.16.0", want: false},
		{name: "empty tag never newer", tag: "", current: "1.16.0", want: false},
		{name: "empty current never newer", tag: "v1.16.0", current: "", want: false},
		{name: "malformed tag never newer", tag: "v2.0.x", current: "1.16.0", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isNewerVersion(tt.tag, tt.current); got != tt.want {
				t.Fatalf("isNewerVersion(%q, %q) = %v, want %v", tt.tag, tt.current, got, tt.want)
			}
		})
	}
}

func TestSafeReleaseTag(t *testing.T) {
	tests := []struct {
		name string
		tag  string
		want bool
	}{
		{name: "normal semver", tag: "v1.12.0", want: true},
		{name: "semver with prerelease", tag: "v1.13.0-rc.1", want: true},
		{name: "tag with plus build", tag: "v1.0.0+build1", want: true},
		{name: "empty", tag: "", want: false},
		{name: "svg onload payload", tag: "<svg/onload=alert(1)>", want: false},
		{name: "attribute-breaking quote", tag: "x\" onmouseover=alert(1)", want: false},
		{name: "script tag", tag: "<script>alert(1)</script>", want: false},
		{name: "ampersand", tag: "v1.0&x", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := safeReleaseTag(tt.tag); got != tt.want {
				t.Fatalf("safeReleaseTag(%q) = %v, want %v", tt.tag, got, tt.want)
			}
		})
	}
}

func TestSafeReleaseURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "https", url: "https://github.com/openinfraops/powershell-dsc-pullserver/releases/tag/v1.12.0", want: true},
		{name: "http", url: "http://example.com/releases/tag/v1.12.0", want: true},
		{name: "empty", url: "", want: false},
		{name: "javascript scheme", url: "javascript:alert(1)", want: false},
		{name: "data scheme", url: "data:text/html,<script>alert(1)</script>", want: false},
		{name: "attribute-breaking", url: "https://x.com\" onmouseover=alert(1)", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := safeReleaseURL(tt.url); got != tt.want {
				t.Fatalf("safeReleaseURL(%q) = %v, want %v", tt.url, got, tt.want)
			}
		})
	}
}
