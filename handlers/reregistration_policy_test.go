package handlers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"

	_ "modernc.org/sqlite"
)

// setupReregDB creates an in-memory SQLite DB with the agents (including
// persistent and reregistration_window_until), dsc_settings and audit tables, and
// configures global.AppConfig (sqlite driver + DSC registration key).
func setupReregDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	// uniqueMemoryDSN returns a :memory: DB in shared cache (cache=shared):
	// all pool connections see the same schema and data.
	t.Cleanup(func() {
		database.Close()
		db.SetShared(nil)
	})

	for _, stmt := range []string{
		`CREATE TABLE agents (
			agent_id TEXT PRIMARY KEY,
			node_name TEXT,
			lcm_version TEXT,
			registration_type TEXT,
			certificate_thumbprint TEXT,
			certificate_subject TEXT,
			certificate_issuer TEXT,
			certificate_notbefore TEXT,
			certificate_notafter TEXT,
			certificate_public_key TEXT,
			certificate_key_algorithm TEXT,
			registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_communication TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			has_error_last_report BOOLEAN DEFAULT 0,
			needs_recompile INTEGER DEFAULT 0,
			force_cert_rotation INTEGER DEFAULT 0,
			deleted_at TIMESTAMP NULL,
			deleted_by TEXT NULL,
			state TEXT,
			reboot_pending INTEGER DEFAULT 0,
			reboot_pending_since TIMESTAMP NULL,
			reboot_requested_by TEXT NULL,
			reboot_loop INTEGER DEFAULT 0,
			reboot_request_count INTEGER DEFAULT 0,
			persistent INTEGER DEFAULT 0,
			reregistration_window_until TIMESTAMP NULL,
			maintenance INTEGER DEFAULT 0,
			maintenance_reason TEXT NULL,
			maintenance_since TIMESTAMP NULL,
			effective_group_id INTEGER NULL,
			quarantined INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE agent_configurations (
			agent_id TEXT,
			configuration_name TEXT,
			PRIMARY KEY (agent_id, configuration_name)
		)`,
		`CREATE TABLE dsc_settings (
			id INTEGER PRIMARY KEY,
			certificate_rotation_enabled INTEGER DEFAULT 0,
			certificate_renewal_days INTEGER DEFAULT 30,
			legacy_imported INTEGER DEFAULT 0,
			reregistration_mode TEXT DEFAULT 'deny',
			ephemeral_reregistration_mode TEXT DEFAULT 'approval',
			default_persistent INTEGER DEFAULT 1,
			persistent_name_regex TEXT NULL,
			non_persistent_name_regex TEXT NULL,
			drift_enabled INTEGER NULL,
			drift_detection_interval_mins INTEGER NULL,
			drift_transition_threshold INTEGER NULL,
			drift_period_hours INTEGER NULL,
			drift_alert_repeat_minutes INTEGER NULL,
			drift_max_resources_per_report INTEGER NULL,
			registration_validation_mode TEXT NOT NULL DEFAULT 'strict',
			group_deployment_enabled INTEGER NOT NULL DEFAULT 0,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_email TEXT,
			action TEXT,
			target TEXT,
			details TEXT,
			before_value TEXT,
			after_value TEXT,
			ip_address TEXT,
			created_at TIMESTAMP
		)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}
	if _, err := database.Exec(`INSERT OR IGNORE INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, legacy_imported, reregistration_mode, ephemeral_reregistration_mode, registration_validation_mode) VALUES (1, 0, 30, 1, 'deny', 'allow', 'lax')`); err != nil {
		t.Fatalf("seed dsc_settings: %v", err)
	}

	old := global.AppConfig
	global.AppConfig = &schema.AppConfig{
		Database:      schema.DBConfig{Driver: "sqlite"},
		DSCPullServer: schema.HTTPConfig{RegistrationKey: "test-registration-key", EnableClientCertValidation: schema.Ptr(false)},
		WebUI:         schema.HTTPConfig{TrustedProxies: []string{}},
	}
	t.Cleanup(func() { global.AppConfig = old })
	db.SetShared(database)
	return database
}

// setReregMode forces the mode of the re-registration policy (#87).
func setReregMode(t *testing.T, database *sql.DB, mode string) {
	t.Helper()
	if _, err := database.Exec(`UPDATE dsc_settings SET reregistration_mode = ? WHERE id = 1`, mode); err != nil {
		t.Fatalf("set reregistration_mode=%s: %v", mode, err)
	}
}

// setEphemeralReregMode forces the mode of the ephemeral node re-registration
// policy (agents.persistent=0).
func setEphemeralReregMode(t *testing.T, database *sql.DB, mode string) {
	t.Helper()
	if _, err := database.Exec(`UPDATE dsc_settings SET ephemeral_reregistration_mode = ? WHERE id = 1`, mode); err != nil {
		t.Fatalf("set ephemeral_reregistration_mode=%s: %v", mode, err)
	}
}

// seedPersistentAgent inserts a node (optionally persistent) with an old
// thumbprint, a state and an optional window bound.
func seedPersistentAgent(t *testing.T, database *sql.DB, agentID, nodeName, thumbprint, state string, persistent bool, windowUntil interface{}) {
	t.Helper()
	persist := 0
	if persistent {
		persist = 1
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, persistent, reregistration_window_until, deleted_at) VALUES (?, ?, ?, ?, ?, ?, NULL)`,
		agentID, nodeName, thumbprint, state, persist, windowUntil); err != nil {
		t.Fatalf("seed agent %s: %v", agentID, err)
	}
}

func countAuditAction(t *testing.T, database *sql.DB, action string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatalf("count audit %s: %v", action, err)
	}
	return n
}

func lastAuditDetails(t *testing.T, database *sql.DB, action string) string {
	t.Helper()
	var details string
	if err := database.QueryRow(`SELECT details FROM audit WHERE action = ? ORDER BY id DESC LIMIT 1`, action).Scan(&details); err != nil {
		t.Fatalf("read audit %s: %v", action, err)
	}
	return details
}

// --- Unit tests of the policy verdict (applyReregistrationPolicy) ---

func TestReregPolicy_DefaultDeny(t *testing.T) {
	database := setupReregDB(t)
	// Default mode = deny (initial dsc_settings row).
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject in deny mode, got %v", dec.action)
	}
	if dec.mode != "deny" || dec.outcome != "denied" {
		t.Fatalf("expected mode=deny outcome=denied, got %s/%s", dec.mode, dec.outcome)
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
	details := lastAuditDetails(t, database, "agent.reregistration")
	if !strings.Contains(details, "OLD -> NEW") || !strings.Contains(details, "mode=deny") || !strings.Contains(details, "outcome=denied") {
		t.Fatalf("audit details missing info: %q", details)
	}
}

// TestReregPolicy_DenySameThumbprintAllowed: deny protects against an identity
// TAKEOVER (a different thumbprint). A re-registration that keeps the SAME
// certificate thumbprint is the same identity — e.g. the companion ReportServer
// registration when ConfigurationManager==reportserver, or an LCM restart —
// regardless of RegistrationMessageType. It is accepted (audited as
// allowed_same_identity).
func TestReregPolicy_DenySameThumbprintAllowed(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)
	if _, err := database.Exec(`UPDATE agents SET registration_type = 'Initial' WHERE agent_id = ?`, "agent-1"); err != nil {
		t.Fatalf("set registration_type: %v", err)
	}

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow (same thumbprint) in deny mode, got %v", dec.action)
	}
	if dec.mode != "deny" || dec.outcome != "allowed_same_identity" {
		t.Fatalf("expected mode=deny outcome=allowed_same_identity, got %s/%s", dec.mode, dec.outcome)
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
	if !strings.Contains(lastAuditDetails(t, database, "agent.reregistration"), "outcome=allowed_same_identity") {
		t.Fatalf("expected allowed_same_identity outcome in audit, got %q", lastAuditDetails(t, database, "agent.reregistration"))
	}
}

// TestReregPolicy_DenySameThumbprintIgnoresRegType: the RegistrationMessageType
// must NOT gate the deny decision (a real double registration carries the SAME
// registration_type). A same-thumbprint re-registration with a DIFFERENT
// registration_type is therefore still accepted.
func TestReregPolicy_DenySameThumbprintIgnoresRegType(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)
	if _, err := database.Exec(`UPDATE agents SET registration_type = 'Initial' WHERE agent_id = ?`, "agent-1"); err != nil {
		t.Fatalf("set registration_type: %v", err)
	}

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "", "Report")
	if dec.action != reregAllow {
		t.Fatalf("expected allow (same thumbprint, different reg type) in deny mode, got %v", dec.action)
	}
	if dec.outcome != "allowed_same_identity" {
		t.Fatalf("expected outcome=allowed_same_identity, got %s", dec.outcome)
	}
}

// TestReregPolicy_DenySameThumbprintNoRegType: even when both the stored and the
// incoming registration types are empty, a same-thumbprint re-registration is
// accepted (the thumbprint is the only signal that matters).
func TestReregPolicy_DenySameThumbprintNoRegType(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "", "")
	if dec.action != reregAllow {
		t.Fatalf("expected allow (same thumbprint, empty reg type) in deny mode, got %v", dec.action)
	}
	if dec.outcome != "allowed_same_identity" {
		t.Fatalf("expected outcome=allowed_same_identity, got %s", dec.outcome)
	}
}

func TestReregPolicy_NonPersistent(t *testing.T) {
	database := setupReregDB(t)
	// Non-persistent node: subject to the ephemeral policy. The seed here sets
	// ephemeral_reregistration_mode to 'allow' (as an existing / operator-set
	// database would — the new-install default is 'approval'). In 'allow' mode
	// re-registration is free. The decision is still audited (option B): the
	// audit trail keeps ephemeral re-registrations observable, but no security
	// notification is derived from a successful re-registration.
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow for non-persistent node, got %v", dec.action)
	}
	if dec.mode != "allow" || dec.outcome != "allowed" {
		t.Fatalf("expected mode=allow outcome=allowed, got %s/%s", dec.mode, dec.outcome)
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit for non-persistent node (allow mode), got %d", n)
	}
	if details := lastAuditDetails(t, database, "agent.reregistration"); !strings.Contains(details, "mode=allow") || !strings.Contains(details, "outcome=allowed") {
		t.Fatalf("expected mode=allow outcome=allowed in audit, got %q", details)
	}
}

func TestReregPolicy_EphemeralDeny(t *testing.T) {
	database := setupReregDB(t)
	// Hardened ephemeral policy: a non-persistent node cannot re-register.
	setEphemeralReregMode(t, database, "deny")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject for ephemeral node in deny mode, got %v", dec.action)
	}
	if dec.mode != "deny" || dec.outcome != "denied" {
		t.Fatalf("expected mode=deny outcome=denied, got %s/%s", dec.mode, dec.outcome)
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit for ephemeral deny, got %d", n)
	}
}

func TestReregPolicy_EphemeralProofMatchingThumbprint(t *testing.T) {
	database := setupReregDB(t)
	setEphemeralReregMode(t, database, "proof")
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", false, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow for ephemeral node in proof mode with matching thumbprint, got %v", dec.action)
	}
	if dec.outcome != "proof_ok" {
		t.Fatalf("expected outcome=proof_ok, got %s", dec.outcome)
	}
}

func TestReregPolicy_EphemeralProofDifferentThumbprint(t *testing.T) {
	database := setupReregDB(t)
	setEphemeralReregMode(t, database, "proof")
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", false, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "BBB", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject for ephemeral node in proof mode with different thumbprint, got %v", dec.action)
	}
	if dec.outcome != "proof_failed" {
		t.Fatalf("expected outcome=proof_failed, got %s", dec.outcome)
	}
}

func TestReregPolicy_EphemeralWindowClosed(t *testing.T) {
	database := setupReregDB(t)
	setEphemeralReregMode(t, database, "window")
	past := time.Now().UTC().Add(-1 * time.Hour).Format("2006-01-02 15:04:05")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, past)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject for ephemeral node in window mode with closed window, got %v", dec.action)
	}
	if dec.outcome != "window_closed" {
		t.Fatalf("expected outcome=window_closed, got %s", dec.outcome)
	}
}

func TestReregPolicy_NewNodeNotGated(t *testing.T) {
	database := setupReregDB(t)
	// New enrollment (unknown agent_id): no policy.
	dec := applyReregistrationPolicy(database, "sqlite", "agent-new", "node-new", "THUMB", "10.0.0.1", true, "", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow for new node, got %v", dec.action)
	}
}

// TestReregPolicy_ExistingNodeEmptyNodeNameRejected verifies the
// GHSA-6rpp-p242-hx28 fix: a re-registration against an EXISTING agent_id (the
// URL-selected row) must carry a NodeName. The URL agent_id is attacker-chosen
// and is NOT covered by the registration MAC, so an empty NodeName must be
// rejected (fail-closed) instead of auto-allowed, otherwise the target's
// certificate binding could be replaced while the re-registration policy (and
// its deny/proof/approval/window controls) is skipped.
func TestReregPolicy_ExistingNodeEmptyNodeNameRejected(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject for empty NodeName on an existing node, got %v", dec.action)
	}
	if dec.outcome != "empty_node_name" {
		t.Fatalf("expected outcome=empty_node_name, got %s", dec.outcome)
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
	if !strings.Contains(lastAuditDetails(t, database, "agent.reregistration"), "empty_node_name") {
		t.Fatalf("expected empty_node_name in audit, got %q", lastAuditDetails(t, database, "agent.reregistration"))
	}
}

// TestReregPolicy_ExistingNodeWhitespaceNodeNameRejected: a whitespace-only
// NodeName is just as invalid as an empty one (the body technically carried a
// NodeName field but with no usable value).
func TestReregPolicy_ExistingNodeWhitespaceNodeNameRejected(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "   ", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject for whitespace NodeName on an existing node, got %v", dec.action)
	}
	if dec.outcome != "empty_node_name" {
		t.Fatalf("expected outcome=empty_node_name, got %s", dec.outcome)
	}
}

// TestReregPolicy_NewNodeEmptyNodeNameStillAllowed: a brand-new enrollment (no
// agent row yet) is NOT subject to the re-registration policy, so an empty
// NodeName there is still allowed (the node is created, not an existing identity
// being replaced). The fix must not break new enrollment.
func TestReregPolicy_NewNodeEmptyNodeNameStillAllowed(t *testing.T) {
	database := setupReregDB(t)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-new", "", "THUMB", "10.0.0.1", true, "", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow for new node with empty NodeName, got %v", dec.action)
	}
}

func TestReregPolicy_TempMigrationNotGated(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "TEMP-abc", "node-1", "", "waiting_for_registration", false, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "THUMB", "10.0.0.1", false, "TEMP-abc", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow for TEMP migration, got %v", dec.action)
	}
}

func TestReregPolicy_AllowMode(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "allow")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow in allow mode, got %v", dec.action)
	}
	if dec.outcome != "allowed" {
		t.Fatalf("expected outcome=allowed, got %s", dec.outcome)
	}
}

func TestReregPolicy_ApprovalMode(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "approval")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregPending {
		t.Fatalf("expected pending in approval mode, got %v", dec.action)
	}
	if dec.outcome != "pending" {
		t.Fatalf("expected outcome=pending, got %s", dec.outcome)
	}
}

func TestReregPolicy_ProofMatchingThumbprint(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "proof")
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	// The same thumbprint (the previously enrolled key) is accepted.
	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow in proof mode with matching thumbprint, got %v", dec.action)
	}
	if dec.outcome != "proof_ok" {
		t.Fatalf("expected outcome=proof_ok, got %s", dec.outcome)
	}
}

func TestReregPolicy_ProofDifferentThumbprint(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "proof")
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	// A different thumbprint is not proof: reject.
	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "BBB", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject in proof mode with different thumbprint, got %v", dec.action)
	}
	if dec.outcome != "proof_failed" {
		t.Fatalf("expected outcome=proof_failed, got %s", dec.outcome)
	}
}

func TestReregPolicy_WindowOpen(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "window")
	future := time.Now().UTC().Add(4 * time.Hour).Format("2006-01-02 15:04:05")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, future)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregAllow {
		t.Fatalf("expected allow in window mode with open window, got %v", dec.action)
	}
	if dec.outcome != "window_open" {
		t.Fatalf("expected outcome=window_open, got %s", dec.outcome)
	}
}

func TestReregPolicy_WindowClosed(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "window")
	past := time.Now().UTC().Add(-1 * time.Hour).Format("2006-01-02 15:04:05")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, past)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject in window mode with closed window, got %v", dec.action)
	}
	if dec.outcome != "window_closed" {
		t.Fatalf("expected outcome=window_closed, got %s", dec.outcome)
	}
}

func TestReregPolicy_WindowNoWindowSet(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "window")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := applyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "", "Initial")
	if dec.action != reregReject {
		t.Fatalf("expected reject in window mode with no window, got %v", dec.action)
	}
	if dec.outcome != "window_closed" {
		t.Fatalf("expected outcome=window_closed, got %s", dec.outcome)
	}
}

// --- Integration: RegisterHandler applies the policy (#87) ---

func signDSCBody(t *testing.T, body []byte, xmsDate, key string) string {
	t.Helper()
	h := sha256.Sum256(body)
	bodyHashB64 := base64.StdEncoding.EncodeToString(h[:])
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(bodyHashB64 + "\n" + xmsDate))
	return "Shared " + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func newRegisterRequest(t *testing.T, agentID string, body []byte, registrationKey string) *http.Request {
	t.Helper()
	xmsDate := "2025-01-01T00:00:00Z"
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes", bytes.NewReader(body))
	req.SetPathValue("node", agentID)
	req.Header.Set("x-ms-date", xmsDate)
	req.Header.Set("Authorization", signDSCBody(t, body, xmsDate, registrationKey))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func reregPayload(nodeName, thumbprint string) []byte {
	payload := map[string]interface{}{
		"AgentInformation": map[string]interface{}{
			"NodeName":   nodeName,
			"LCMVersion": "1.0",
		},
		"RegistrationInformation": map[string]interface{}{
			"RegistrationMessageType": "Renewal",
			"CertificateInformation": map[string]interface{}{
				"Thumbprint": thumbprint,
				"Subject":    "subject",
				"Issuer":     "issuer",
				"NotBefore":  "2026-01-01",
				"NotAfter":   "2031-01-01",
			},
		},
	}
	b, _ := json.Marshal(payload)
	return b
}

func TestRegisterHandler_DenyRejectsPersistent(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	// Deny mode (default): a persistent node cannot re-register.
	body := reregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on deny re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_EphemeralDenyRejects(t *testing.T) {
	database := setupReregDB(t)
	// Ephemeral policy hardened to deny: a non-persistent node cannot re-register
	// with a different thumbprint.
	setEphemeralReregMode(t, database, "deny")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	body := reregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on deny re-registration of ephemeral node, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_ApprovalSetsPending(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "approval")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	body := reregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on approval re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	var state string
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = ?`, "agent-1").Scan(&state); err != nil {
		t.Fatalf("read state: %v", err)
	}
	if state != "pending_reregistration" {
		t.Fatalf("expected state pending_reregistration, got %q", state)
	}
	var thumb string
	_ = database.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, "agent-1").Scan(&thumb)
	// RegisterHandler normalizes the thumbprint to lowercase.
	if thumb != "new" {
		t.Fatalf("expected thumbprint refreshed to new, got %q", thumb)
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_ProofMatchingAccepts(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "proof")
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	body := reregPayload("node-1", "AAA")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on proof-matched re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
	if !strings.Contains(lastAuditDetails(t, database, "agent.reregistration"), "proof_ok") {
		t.Fatalf("expected proof_ok outcome, got %q", lastAuditDetails(t, database, "agent.reregistration"))
	}
}

// TestRegisterHandler_EmptyNodeNameRejects verifies the GHSA-6rpp-p242-hx28 fix
// end-to-end: a caller that omits AgentInformation.NodeName but names an EXISTING
// agent_id in the URL must be rejected (403) and the target's stored certificate
// binding must NOT be replaced.
func TestRegisterHandler_EmptyNodeNameRejects(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	// Empty NodeName (omitted AgentInformation) with a NEW thumbprint, naming the
	// existing agent_id in the URL. Under the old behaviour this auto-allowed and
	// replaced the certificate binding.
	body := reregPayload("", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on empty-NodeName re-registration against an existing agent, got %d (body=%s)", w.Code, w.Body.String())
	}
	var thumb string
	if err := database.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, "agent-1").Scan(&thumb); err != nil {
		t.Fatalf("read thumbprint: %v", err)
	}
	if thumb != "OLD" {
		t.Fatalf("expected the certificate binding to be preserved (OLD), got %q", thumb)
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_ProofDifferentRejects(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "proof")
	seedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	body := reregPayload("node-1", "BBB")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on proof-mismatch, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := countAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_WindowOpenAccepts(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "window")
	future := time.Now().UTC().Add(4 * time.Hour).Format("2006-01-02 15:04:05")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, future)

	body := reregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on open window re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(lastAuditDetails(t, database, "agent.reregistration"), "window_open") {
		t.Fatalf("expected window_open outcome, got %q", lastAuditDetails(t, database, "agent.reregistration"))
	}
}

func TestRegisterHandler_WindowClosedRejects(t *testing.T) {
	database := setupReregDB(t)
	setReregMode(t, database, "window")
	past := time.Now().UTC().Add(-1 * time.Hour).Format("2006-01-02 15:04:05")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, past)

	body := reregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on closed window, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestGetDscAction_PendingReregBlocksConfig verifies that a node in
// 'pending_reregistration' does not receive its configuration (#87).
func TestGetDscAction_PendingReregBlocksConfig(t *testing.T) {
	database := setupReregDB(t)
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "pending_reregistration", true, nil)
	if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, "agent-1", "node-1"); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/agent-1/GetDscAction", strings.NewReader(`{}`))
	req.SetPathValue("node", "agent-1")
	w := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(w, req, "agent-1")

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 (configuration not served) for pending re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// --- Integration: admin API (#87) ---

func TestAdminSetPersistentHandler(t *testing.T) {
	database := setupReregDB(t)
	token := seedAPIToken(t, database, "admin")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/agent-1/persistent", bytes.NewReader([]byte(`{"persistent": true}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	SetAgentPersistentHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on set persistent, got %d (body=%s)", w.Code, w.Body.String())
	}
	var persistent int
	if err := database.QueryRow(`SELECT persistent FROM agents WHERE agent_id = ?`, "agent-1").Scan(&persistent); err != nil {
		t.Fatalf("read persistent: %v", err)
	}
	if persistent != 1 {
		t.Fatalf("expected persistent=1, got %d", persistent)
	}
	if n := countAuditAction(t, database, "agent.persistent"); n != 1 {
		t.Fatalf("expected 1 persistent audit, got %d", n)
	}
}

func TestAdminApproveReregistrationHandler(t *testing.T) {
	database := setupReregDB(t)
	token := seedAPIToken(t, database, "admin")
	seedPersistentAgent(t, database, "agent-1", "node-1", "NEW", "pending_reregistration", true, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/approve-reregistration", nil)
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	ApproveReregistrationHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on approve re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	var state string
	if err := database.QueryRow(`SELECT state FROM agents WHERE agent_id = ?`, "agent-1").Scan(&state); err != nil {
		t.Fatalf("read state: %v", err)
	}
	if state != "pending_apply" {
		t.Fatalf("expected state pending_apply after approval, got %q", state)
	}
	if n := countAuditAction(t, database, "agent.approve_reregistration"); n != 1 {
		t.Fatalf("expected 1 approve audit, got %d", n)
	}
}

func TestAdminSetReregWindowHandler(t *testing.T) {
	database := setupReregDB(t)
	token := seedAPIToken(t, database, "admin")
	// The window is only honored in "window" mode: the handler refuses to open
	// one under any other mode (which would silently have no effect).
	setReregMode(t, database, "window")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/reregistration-window", bytes.NewReader([]byte(`{"hours": 4}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	SetReregistrationWindowHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on set window, got %d (body=%s)", w.Code, w.Body.String())
	}
	var window sql.NullString
	if err := database.QueryRow(`SELECT reregistration_window_until FROM agents WHERE agent_id = ?`, "agent-1").Scan(&window); err != nil {
		t.Fatalf("read window: %v", err)
	}
	if !window.Valid || window.String == "" {
		t.Fatalf("expected a window to be set, got %q", window.String)
	}
	if n := countAuditAction(t, database, "agent.reregistration_window"); n != 1 {
		t.Fatalf("expected 1 window audit, got %d", n)
	}
}

func TestAdminSetReregWindowHandler_RefusedOutsideWindowMode(t *testing.T) {
	database := setupReregDB(t)
	token := seedAPIToken(t, database, "admin")
	seedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	// The default mode is "deny": opening a window would have no effect, so the
	// handler must refuse it.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/reregistration-window", bytes.NewReader([]byte(`{"hours": 4}`)))
	req.SetPathValue("id", "agent-1")
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	SetReregistrationWindowHandler(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 outside window mode, got %d (body=%s)", w.Code, w.Body.String())
	}
	var window sql.NullString
	if err := database.QueryRow(`SELECT reregistration_window_until FROM agents WHERE agent_id = ?`, "agent-1").Scan(&window); err != nil {
		t.Fatalf("read window: %v", err)
	}
	if window.Valid {
		t.Fatalf("expected no window to be set, got %q", window.String)
	}
	if n := countAuditAction(t, database, "agent.reregistration_window"); n != 0 {
		t.Fatalf("expected 0 window audit, got %d", n)
	}
}
