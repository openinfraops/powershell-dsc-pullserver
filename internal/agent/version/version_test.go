package version

import (
	"strings"
	"testing"
)

func TestShort(t *testing.T) {
	Version = "0.1.0"
	Commit = "abc123"
	s := Short()
	if !strings.Contains(s, "agent-v0.1.0") {
		t.Fatalf("Short() = %q, want it to contain %q", s, "agent-v0.1.0")
	}
	if !strings.Contains(s, "abc123") {
		t.Fatalf("Short() = %q, want it to contain commit %q", s, "abc123")
	}
}

func TestShortDefaults(t *testing.T) {
	Version = "dev"
	Commit = "none"
	got := Short()
	if !strings.Contains(got, "agent-vdev") {
		t.Fatalf("Short() = %q, a dev build must be clearly identifiable", got)
	}
	if !strings.Contains(got, "commit none") {
		t.Fatalf("Short() = %q, want the default commit shown", got)
	}
}
