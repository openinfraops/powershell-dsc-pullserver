package utils

import (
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
		return raw[start+10 : end]
	}

	// Fallback: some clients send the GUID directly in the URL. In that case, we
	// return it as-is (without any surrounding quotes).
	return strings.Trim(raw, "'\"")
}
