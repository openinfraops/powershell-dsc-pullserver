package handlers

import "testing"

// TestAuditRegistrationValidationWarning verifies the SOFT, observational
// registration validation (roadmap item 1): a malformed AgentId or an empty
// NodeName is audited (action agent.register_validation) but the registration is
// still accepted — no security notification is raised. A well-formed GUID and a
// non-empty NodeName produce no such audit.
func TestAuditRegistrationValidationWarning(t *testing.T) {
	database := setupIdentityAuditDB(t)

	// 1. Malformed AgentId + empty NodeName -> two audit rows.
	auditRegistrationValidationWarning(database, "sqlite", "agent-1", "", "10.0.0.1")
	if n := countAuditRows(t, database, "agent.register_validation"); n != 2 {
		t.Fatalf("expected 2 register_validation audits (malformed AgentId + empty NodeName), got %d", n)
	}

	// 2. Valid dashed GUID + non-empty NodeName -> no validation audit.
	auditRegistrationValidationWarning(database, "sqlite", "9B8DF8D2-2A1E-11EE-84B4-005056B8D6BE", "node-1", "10.0.0.1")
	if n := countAuditRows(t, database, "agent.register_validation"); n != 2 {
		t.Fatalf("expected no additional register_validation audits for a valid registration, got %d", n)
	}

	// 3. 32-hex no-dash GUID is accepted (not flagged as malformed).
	auditRegistrationValidationWarning(database, "sqlite", "9b8df8d22a1e11ee84b4005056b8d6be", "node-2", "10.0.0.2")
	if n := countAuditRows(t, database, "agent.register_validation"); n != 2 {
		t.Fatalf("expected no validation audit for a 32-hex GUID, got %d", n)
	}
}

// TestIsValidGUID covers the GUID (RFC 4122 UUID) shapes accepted by the soft
// registration validation: canonical dashed, braced dashed (§2.2.3.4 URI
// example), and compact 32-hex no-dash.
func TestIsValidGUID(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"9B8DF8D2-2A1E-11EE-84B4-005056B8D6BE", true},              // canonical dashed
		{"{9B8DF8D2-2A1E-11EE-84B4-005056B8D6BE}", true},            // braced dashed (§2.2.3.4 example)
		{"9b8df8d2-2a1e-11ee-84b4-005056b8d6be", true},              // lowercase dashed
		{"9b8df8d22a1e11ee84b4005056b8d6be", true},                  // 32-hex, no dashes
		{"agent-1", false},                                          // not a GUID
		{"", false},                                                 // empty
		{"not-a-guid", false},                                       // not a GUID
		{"9B8DF8D2-2A1E-11EE-84B4-005056B8D6B", false},              // too short
		{"{9B8DF8D2-2A1E-11EE-84B4-005056B8D6B}", false},            // braced, too short
		{"zzzzzzzz-2a1e-11ee-84b4-005056b8d6be", false},             // non-hex
		{"34C8104D-F7BA-4672-8226-0809B0A3BEC3", true},              // spec §2.2.2.6 example
		{"{34C8104D-F7BA-4672-8226-0809B0A3BEC3}", true},            // spec §2.2.3.4 example
	}
	for _, c := range cases {
		if got := isValidGUID(c.in); got != c.want {
			t.Errorf("isValidGUID(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}
