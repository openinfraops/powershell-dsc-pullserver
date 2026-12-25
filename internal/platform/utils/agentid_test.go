package utils

import (
	"strings"
	"testing"
)

func TestExtractAgentId(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "classic DSC node segment",
			raw:  "Nodes(AgentId='E7BCBD5C-368C-11EE-9B28-005056B8B9CC')",
			want: "e7bcbd5c-368c-11ee-9b28-005056b8b9cc",
		},
		{
			name: "agent id segment only",
			raw:  "(AgentId='E7BCBD5C-368C-11EE-9B28-005056B8B9CC')",
			want: "e7bcbd5c-368c-11ee-9b28-005056b8b9cc",
		},
		{
			name: "raw guid fallback",
			raw:  "E7BCBD5C-368C-11EE-9B28-005056B8B9CC",
			want: "e7bcbd5c-368c-11ee-9b28-005056b8b9cc",
		},
		{
			name: "raw quoted guid fallback",
			raw:  "'E7BCBD5C-368C-11EE-9B28-005056B8B9CC'",
			want: "e7bcbd5c-368c-11ee-9b28-005056b8b9cc",
		},
		{
			name: "braced guid",
			raw:  "(AgentId='{E7BCBD5C-368C-11EE-9B28-005056B8B9CC}')",
			want: "e7bcbd5c-368c-11ee-9b28-005056b8b9cc",
		},
		{
			name: "hyphenless guid",
			raw:  "(AgentId='E7BCBD5C368C11EE9B28005056B8B9CC')",
			want: "e7bcbd5c-368c-11ee-9b28-005056b8b9cc",
		},
		{
			name: "non-guid value kept lower-cased",
			raw:  "(AgentId='MyNode-01')",
			want: "mynode-01",
		},
		{
			name: "empty input",
			raw:  "",
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExtractAgentId(tt.raw)
			if got != tt.want {
				t.Fatalf("ExtractAgentId(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestCanonicalAgentID(t *testing.T) {
	// The same GUID in different wire shapes must canonicalise to one value.
	want := "e7bcbd5c-368c-11ee-9b28-005056b8b9cc"
	for _, in := range []string{
		"E7BCBD5C-368C-11EE-9B28-005056B8B9CC",
		"e7bcbd5c-368c-11ee-9b28-005056b8b9cc",
		"{E7BCBD5C-368C-11EE-9B28-005056B8B9CC}",
		"E7BCBD5C368C11EE9B28005056B8B9CC",
		"  E7BCBD5C-368C-11EE-9B28-005056B8B9CC  ",
	} {
		got, ok := CanonicalAgentID(in)
		if !ok {
			t.Fatalf("CanonicalAgentID(%q) reported invalid", in)
		}
		if got != want {
			t.Fatalf("CanonicalAgentID(%q) = %q, want %q", in, got, want)
		}
	}

	// Non-GUID inputs are rejected.
	for _, in := range []string{"", "not-a-guid", "E7BCBD5C-368C-11EE", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"} {
		if got, ok := CanonicalAgentID(in); ok || got != "" {
			t.Fatalf("CanonicalAgentID(%q) = (%q, %v), want (\"\", false)", in, got, ok)
		}
	}
}

func TestCanonicalOrTrimmed(t *testing.T) {
	if got := canonicalOrTrimmed("E7BCBD5C-368C-11EE-9B28-005056B8B9CC"); !strings.Contains(got, "e7bcbd5c-368c-11ee-9b28-005056b8b9cc") {
		t.Fatalf("canonicalOrTrimmed canonical GUID = %q", got)
	}
	if got := canonicalOrTrimmed("MyNode-01"); got != "mynode-01" {
		t.Fatalf("canonicalOrTrimmed non-GUID = %q, want mynode-01", got)
	}
}
