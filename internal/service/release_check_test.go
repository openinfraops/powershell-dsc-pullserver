package service

import "testing"

func TestVersionsEqualIgnoringVPrefix(t *testing.T) {
	tests := []struct {
		name string
		a    string
		b    string
		want bool
	}{
		{name: "same without prefix", a: "1.1.3", b: "1.1.3", want: true},
		{name: "latest has v prefix", a: "v1.1.3", b: "1.1.3", want: true},
		{name: "current has v prefix", a: "1.1.3", b: "v1.1.3", want: true},
		{name: "both have v prefix", a: "v1.1.3", b: "v1.1.3", want: true},
		{name: "uppercase V prefix", a: "V1.1.3", b: "1.1.3", want: true},
		{name: "different versions", a: "v1.1.4", b: "1.1.3", want: false},
		{name: "empty latest", a: "", b: "1.1.3", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := versionsEqualIgnoringVPrefix(tt.a, tt.b)
			if got != tt.want {
				t.Fatalf("versionsEqualIgnoringVPrefix(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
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
