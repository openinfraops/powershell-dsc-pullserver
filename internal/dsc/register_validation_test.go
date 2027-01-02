package dsc

import (
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestValidateRegistrationFields verifies the AgentId/NodeName registration
// validation policy (roadmap item 1) per dsc_settings.registration_validation_mode:
//   - lax: a malformed AgentId or an empty NodeName is audited (action
//     agent.register_validation) but the registration is ACCEPTED (v1.16
//     behavior), no security notification is raised.
//   - strict: a malformed AgentId or an empty NodeName is REJECTED (no audit,
//     reason returned).
//
// A well-formed GUID and a non-empty NodeName produce no audit in either mode.
func TestValidateRegistrationFields(t *testing.T) {
	database := testutil.SetupIdentityAuditDB(t)

	// --- lax mode: accept + audit ---

	// 1. Malformed AgentId + empty NodeName -> two audit rows, accepted.
	if rejected, _ := validateRegistrationFields(database, "sqlite", "agent-1", "", "10.0.0.1", "lax"); rejected {
		t.Fatalf("lax: malformed AgentId / empty NodeName must be accepted")
	}
	if n := testutil.CountAuditRows(t, database, "agent.register_validation"); n != 2 {
		t.Fatalf("lax: expected 2 register_validation audits (malformed AgentId + empty NodeName), got %d", n)
	}

	// 2. Valid dashed GUID + non-empty NodeName -> no validation audit.
	if rejected, _ := validateRegistrationFields(database, "sqlite", "9B8DF8D2-2A1E-11EE-84B4-005056B8D6BE", "node-1", "10.0.0.1", "lax"); rejected {
		t.Fatalf("lax: valid registration must be accepted")
	}
	if n := testutil.CountAuditRows(t, database, "agent.register_validation"); n != 2 {
		t.Fatalf("lax: expected no additional register_validation audits for a valid registration, got %d", n)
	}

	// 3. 32-hex no-dash GUID is accepted (not flagged as malformed).
	if rejected, _ := validateRegistrationFields(database, "sqlite", "9b8df8d22a1e11ee84b4005056b8d6be", "node-2", "10.0.0.2", "lax"); rejected {
		t.Fatalf("lax: 32-hex GUID must be accepted")
	}
	if n := testutil.CountAuditRows(t, database, "agent.register_validation"); n != 2 {
		t.Fatalf("lax: expected no validation audit for a 32-hex GUID, got %d", n)
	}

	// --- strict mode: reject, no audit ---

	// 4. Malformed AgentId -> rejected (400).
	if rejected, msg := validateRegistrationFields(database, "sqlite", "agent-1", "node-1", "10.0.0.1", "strict"); !rejected {
		t.Fatalf("strict: malformed AgentId must be rejected")
	} else if msg == "" {
		t.Fatalf("strict: rejection must carry a reason")
	}

	// 5. Empty NodeName -> rejected (400).
	if rejected, _ := validateRegistrationFields(database, "sqlite", "9B8DF8D2-2A1E-11EE-84B4-005056B8D6BE", "  ", "10.0.0.1", "strict"); !rejected {
		t.Fatalf("strict: empty/whitespace NodeName must be rejected")
	}

	// 6. Valid registration -> accepted, no audit (still 2 rows from lax tests).
	if rejected, _ := validateRegistrationFields(database, "sqlite", "9B8DF8D2-2A1E-11EE-84B4-005056B8D6BE", "node-3", "10.0.0.1", "strict"); rejected {
		t.Fatalf("strict: valid registration must be accepted")
	}
	if n := testutil.CountAuditRows(t, database, "agent.register_validation"); n != 2 {
		t.Fatalf("strict: no validation audit expected, got %d", n)
	}

	// 7. Empty AgentId is NOT flagged (per MS-DSCPM, AgentId is free-form if
	//    absent) — even in strict mode it is accepted as long as NodeName is set.
	if rejected, _ := validateRegistrationFields(database, "sqlite", "", "node-4", "10.0.0.1", "strict"); rejected {
		t.Fatalf("strict: empty AgentId must be accepted (only a malformed non-empty value is rejected)")
	}
}

// TestRegisterHandler_StrictRejectsMalformedAgentId verifies the end-to-end
// strict path (roadmap item 1): with registration_validation_mode=strict, an
// authenticated registration carrying a malformed AgentId is rejected with 400
// and NOT persisted.
func TestRegisterHandler_StrictRejectsMalformedAgentId(t *testing.T) {
	database := testutil.SetupReregDB(t)
	if _, err := database.Exec(`UPDATE dsc_settings SET registration_validation_mode = 'strict' WHERE id = 1`); err != nil {
		t.Fatalf("set strict mode: %v", err)
	}

	body := testutil.ReregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed AgentId in strict mode, got %d (body=%s)", w.Code, w.Body.String())
	}
	var count int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, "agent-1").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected no agent persisted in strict mode, got %d", count)
	}
}

// TestRegisterHandler_StrictRejectsEmptyNodeName verifies the end-to-end strict
// path: with registration_validation_mode=strict, an authenticated registration
// with an empty NodeName is rejected with 400 and NOT persisted.
func TestRegisterHandler_StrictRejectsEmptyNodeName(t *testing.T) {
	database := testutil.SetupReregDB(t)
	if _, err := database.Exec(`UPDATE dsc_settings SET registration_validation_mode = 'strict' WHERE id = 1`); err != nil {
		t.Fatalf("set strict mode: %v", err)
	}

	body := testutil.ReregPayload("", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty NodeName in strict mode, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestRegisterHandler_LaxAcceptsMalformed verifies the end-to-end lax path: with
// registration_validation_mode=lax, the same malformed AgentId is ACCEPTED (the
// registration succeeds via the re-registration policy) and an observational
// agent.register_validation audit is written.
func TestRegisterHandler_LaxAcceptsMalformed(t *testing.T) {
	database := testutil.SetupReregDB(t)
	// testutil.SetupReregDB seeds registration_validation_mode='lax'.
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	body := testutil.ReregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	// lax + deny re-registration policy (default in testutil.SetupReregDB): the policy
	// rejects the re-registration AFTER the soft validation, so the response is
	// 403 (policy), not 400 (validation). The agent.register_validation audit is
	// still written.
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from re-registration policy in lax mode, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := testutil.CountAuditAction(t, database, "agent.register_validation"); n != 1 {
		t.Fatalf("expected 1 register_validation audit in lax mode, got %d", n)
	}
}

// TestIsValidGUID covers the GUID (RFC 4122 UUID) shapes accepted by the
// registration validation: canonical dashed, braced dashed (§2.2.3.4 URI
// example), and compact 32-hex no-dash.
func TestIsValidGUID(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"9B8DF8D2-2A1E-11EE-84B4-005056B8D6BE", true},   // canonical dashed
		{"{9B8DF8D2-2A1E-11EE-84B4-005056B8D6BE}", true}, // braced dashed (§2.2.3.4 example)
		{"9b8df8d2-2a1e-11ee-84b4-005056b8d6be", true},   // lowercase dashed
		{"9b8df8d22a1e11ee84b4005056b8d6be", true},       // 32-hex, no dashes
		{"agent-1", false},    // not a GUID
		{"", false},           // empty
		{"not-a-guid", false}, // not a GUID
		{"9B8DF8D2-2A1E-11EE-84B4-005056B8D6B", false},   // too short
		{"{9B8DF8D2-2A1E-11EE-84B4-005056B8D6B}", false}, // braced, too short
		{"zzzzzzzz-2a1e-11ee-84b4-005056b8d6be", false},  // non-hex
		{"34C8104D-F7BA-4672-8226-0809B0A3BEC3", true},   // spec §2.2.2.6 example
		{"{34C8104D-F7BA-4672-8226-0809B0A3BEC3}", true}, // spec §2.2.3.4 example
	}
	for _, c := range cases {
		if got := isValidGUID(c.in); got != c.want {
			t.Errorf("isValidGUID(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestValidNodeName covers the SEC2/F5 node-name validation: safe names (FQDN,
// NetBIOS) pass; names that would escape the output directory or be handed to the
// compiler unsanitized are rejected.
func TestValidNodeName(t *testing.T) {
	valid := []string{
		"node-01",
		"RWAPPSAIGUI001",
		"web-prod-01.corp.example.com", // FQDN
		"WEB01",                        // NetBIOS
		"a",                            // single char
		"a.b_c-d",
		strings.Repeat("a", 63), // 63-char name (upper bound)
	}
	for _, s := range valid {
		if !validNodeName(s) {
			t.Errorf("validNodeName(%q) = false, want true", s)
		}
	}

	invalid := []string{
		"",                       // empty
		"a/b",                    // path separator
		`..\..\x`,                // traversal (backslash + dots)
		`a\b`,                    // backslash separator
		"a;b",                    // semicolon
		"$(x)",                   // shell metacharacters
		"..",                     // traversal
		"a..b",                   // traversal sequence inside
		"has space",              // space
		"has\x00nul",             // NUL
		".leading-dot",           // leading dot
		"trailing-dot.",          // trailing dot
		"-leading-dash",          // leading dash
		"trailing-dash-",         // trailing dash
		"café",                   // non-ASCII
		strings.Repeat("a", 64),  // 64 chars (too long)
		strings.Repeat("a", 300), // too long (300 chars)
	}
	for _, s := range invalid {
		if validNodeName(s) {
			t.Errorf("validNodeName(%q) = true, want false", s)
		}
	}
}
