package utils

import (
	"encoding/hex"
	"strings"
)

// ExtractAgentId extracts the AgentId from a segment of the form (AgentId='...')
func ExtractAgentId(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}

	// Supports (AgentId='...') or Nodes(AgentId='...')
	start := strings.Index(raw, "(AgentId='")
	end := strings.LastIndex(raw, "')")
	if start != -1 && end != -1 && end > start+10 {
		return canonicalOrTrimmed(raw[start+10 : end])
	}

	// Fallback: some clients send the GUID directly in the URL. In that case, we
	// return it as-is (without any surrounding quotes).
	return canonicalOrTrimmed(strings.Trim(raw, "'\""))
}

// canonicalOrTrimmed returns the canonical (lower-cased, dashed) form of the
// value when it is a well-formed GUID, otherwise the value trimmed and lower-cased
// (the SEC2/F13 rule: a non-GUID value is kept as-is, but lower-cased, so lookups
// are case-insensitive on both SQLite and SQL Server).
func canonicalOrTrimmed(s string) string {
	if canon, ok := CanonicalAgentID(s); ok {
		return canon
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// CanonicalAgentID normalises a GUID/AgentId to its canonical lower-case dashed
// form (8-4-4-4-12), stripping `-`, `{`, `}` and surrounding whitespace, and
// lower-casing. It returns (value, true) when the input is a well-formed 32-hex
// GUID; otherwise it returns ("", false) and the caller decides what to do (a
// non-GUID value is kept as-is in lax mode). SEC2/F13: the same GUID can arrive
// braced, hyphenless, upper- or lower-case; canonicalising it once at the boundary
// makes the agent_id, the unique key and the certificate binding behave the same
// on SQLite (case-sensitive) and SQL Server (case-insensitive).
func CanonicalAgentID(s string) (string, bool) {
	h := strings.NewReplacer("-", "", "{", "", "}", "").Replace(strings.TrimSpace(s))
	if len(h) != 32 {
		return "", false
	}
	h = strings.ToLower(h)
	if _, err := hex.DecodeString(h); err != nil {
		return "", false
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], true
}
