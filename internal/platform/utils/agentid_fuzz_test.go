package utils

import (
	"strings"
	"testing"
)

// FuzzExtractAgentId fuzzes the AgentId extraction from a node segment of the
// form (AgentId='<guid>') (or a bare GUID delivered in the URL). These strings
// come from the node's registration URI, so they are fully attacker-controlled.
// Property (SEC2/F13): when the whole input, once trimmed of surrounding
// whitespace/quotes, is a well-formed GUID, the extracted value must be its
// canonical lower-cased dashed form. The function must never panic on arbitrary
// untrusted input.
func FuzzExtractAgentId(f *testing.F) {
	for _, s := range []string{
		"Nodes(AgentId='E7BCBD5C-368C-11EE-9B28-005056B8B9CC')",
		"(AgentId='E7BCBD5C-368C-11EE-9B28-005056B8B9CC')",
		"E7BCBD5C-368C-11EE-9B28-005056B8B9CC",
		"'E7BCBD5C-368C-11EE-9B28-005056B8B9CC'",
		"(AgentId='{E7BCBD5C-368C-11EE-9B28-005056B8B9CC}')",
		"(AgentId='E7BCBD5C368C11EE9B28005056B8B9CC')",
		"(AgentId='MyNode-01')",
		"",
		"   ",
		"not a guid at all",
		"\x00\x01\xff",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		out := ExtractAgentId(raw)
		trimmed := strings.TrimSpace(strings.Trim(raw, "'\""))
		if canon, ok := CanonicalAgentID(trimmed); ok {
			if out != canon {
				t.Fatalf("ExtractAgentId(%q) = %q, want canonical %q", raw, out, canon)
			}
		}
	})
}

// FuzzCanonicalAgentID fuzzes the GUID canonicalisation (used to normalise an
// agent_id at the registration / certificate-binding boundary). Property: when
// it reports ok, the returned value is exactly the lower-cased dashed 8-4-4-4-12
// form (36 chars, dashes at offsets 8/13/18/23, hex elsewhere). It must never
// panic on arbitrary input.
func FuzzCanonicalAgentID(f *testing.F) {
	for _, s := range []string{
		"E7BCBD5C-368C-11EE-9B28-005056B8B9CC",
		"e7bcbd5c-368c-11ee-9b28-005056b8b9cc",
		"E7BCBD5C368C11EE9B28005056B8B9CC",
		"{E7BCBD5C-368C-11EE-9B28-005056B8B9CC}",
		"",
		"not-a-guid",
		"E7BCBD5C-368C-11EE-9B28-005056B8B9C", // 31 hex chars
		"E7BCBD5C-368C-11EE-9B28-005056B8B9CGG",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, ok := CanonicalAgentID(s)
		if !ok {
			return
		}
		if len(out) != 36 {
			t.Fatalf("CanonicalAgentID(%q) ok but len=%d (want 36)", s, len(out))
		}
		for i := 0; i < len(out); i++ {
			c := out[i]
			switch i {
			case 8, 13, 18, 23:
				if c != '-' {
					t.Fatalf("CanonicalAgentID(%q) ok but dash missing at %d: %q", s, i, out)
				}
			default:
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					t.Fatalf("CanonicalAgentID(%q) ok but non lower-hex byte %q at %d", s, c, i)
				}
			}
		}
	})
}
