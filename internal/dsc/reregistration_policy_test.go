package dsc

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"

	_ "modernc.org/sqlite"
)

// testutil.SetupReregDB creates an in-memory SQLite DB with the agents (including
// persistent and reregistration_window_until), dsc_settings and audit tables, and
// configures config.Current (sqlite driver + DSC registration key).
func setupReregDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	// testutil.UniqueMemoryDSN returns a :memory: DB in shared cache (cache=shared):
	// all pool connections see the same schema and data.
	t.Cleanup(func() {
		database.Close()
		store.SetShared(nil)
	})

	for _, stmt := range []string{
		`CREATE TABLE agents (
			agent_id TEXT PRIMARY KEY,
			internal_dsc_id TEXT,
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

	old := config.Current
	config.Current = &config.AppConfig{
		Database:      config.DBConfig{Driver: "sqlite"},
		DSCPullServer: config.HTTPConfig{RegistrationKey: "test-registration-key", EnableClientCertValidation: config.Ptr(false)},
		WebUI:         config.HTTPConfig{TrustedProxies: []string{}},
	}
	t.Cleanup(func() { config.Current = old })
	store.SetShared(database)
	return database
}

// setReregMode forces the mode of the re-registration policy (#87).
func setReregMode(t *testing.T, database *sql.DB, mode string) {
	t.Helper()
	if _, err := database.Exec(`UPDATE dsc_settings SET reregistration_mode = ? WHERE id = 1`, mode); err != nil {
		t.Fatalf("set reregistration_mode=%s: %v", mode, err)
	}
}

// testutil.SetEphemeralReregMode forces the mode of the ephemeral node re-registration
// policy (agents.persistent=0).
func setEphemeralReregMode(t *testing.T, database *sql.DB, mode string) {
	t.Helper()
	if _, err := database.Exec(`UPDATE dsc_settings SET ephemeral_reregistration_mode = ? WHERE id = 1`, mode); err != nil {
		t.Fatalf("set ephemeral_reregistration_mode=%s: %v", mode, err)
	}
}

// testutil.SeedPersistentAgent inserts a node (optionally persistent) with an old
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

// --- Unit tests of the policy verdict (ApplyReregistrationPolicy) ---

func TestReregPolicy_DefaultDeny(t *testing.T) {
	database := testutil.SetupReregDB(t)
	// Default mode = deny (initial dsc_settings row).
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject in deny mode, got %v", dec.Action)
	}
	if dec.Mode != "deny" || dec.Outcome != "denied" {
		t.Fatalf("expected mode=deny outcome=denied, got %s/%s", dec.Mode, dec.Outcome)
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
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
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)
	if _, err := database.Exec(`UPDATE agents SET registration_type = 'Initial' WHERE agent_id = ?`, "agent-1"); err != nil {
		t.Fatalf("set registration_type: %v", err)
	}

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "Initial")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow (same thumbprint) in deny mode, got %v", dec.Action)
	}
	if dec.Mode != "deny" || dec.Outcome != "allowed_same_identity" {
		t.Fatalf("expected mode=deny outcome=allowed_same_identity, got %s/%s", dec.Mode, dec.Outcome)
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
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
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)
	if _, err := database.Exec(`UPDATE agents SET registration_type = 'Initial' WHERE agent_id = ?`, "agent-1"); err != nil {
		t.Fatalf("set registration_type: %v", err)
	}

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "Report")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow (same thumbprint, different reg type) in deny mode, got %v", dec.Action)
	}
	if dec.Outcome != "allowed_same_identity" {
		t.Fatalf("expected outcome=allowed_same_identity, got %s", dec.Outcome)
	}
}

// TestReregPolicy_DenySameThumbprintNoRegType: even when both the stored and the
// incoming registration types are empty, a same-thumbprint re-registration is
// accepted (the thumbprint is the only signal that matters).
func TestReregPolicy_DenySameThumbprintNoRegType(t *testing.T) {
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow (same thumbprint, empty reg type) in deny mode, got %v", dec.Action)
	}
	if dec.Outcome != "allowed_same_identity" {
		t.Fatalf("expected outcome=allowed_same_identity, got %s", dec.Outcome)
	}
}

func TestReregPolicy_NonPersistent(t *testing.T) {
	database := testutil.SetupReregDB(t)
	// Non-persistent node: subject to the ephemeral policy. The seed here sets
	// ephemeral_reregistration_mode to 'allow' (as an existing / operator-set
	// database would — the new-install default is 'approval'). In 'allow' mode
	// re-registration is free. The decision is still audited (option B): the
	// audit trail keeps ephemeral re-registrations observable, but no security
	// notification is derived from a successful re-registration.
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow for non-persistent node, got %v", dec.Action)
	}
	if dec.Mode != "allow" || dec.Outcome != "allowed" {
		t.Fatalf("expected mode=allow outcome=allowed, got %s/%s", dec.Mode, dec.Outcome)
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit for non-persistent node (allow mode), got %d", n)
	}
	if details := lastAuditDetails(t, database, "agent.reregistration"); !strings.Contains(details, "mode=allow") || !strings.Contains(details, "outcome=allowed") {
		t.Fatalf("expected mode=allow outcome=allowed in audit, got %q", details)
	}
}

func TestReregPolicy_EphemeralDeny(t *testing.T) {
	database := testutil.SetupReregDB(t)
	// Hardened ephemeral policy: a non-persistent node cannot re-register.
	testutil.SetEphemeralReregMode(t, database, "deny")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject for ephemeral node in deny mode, got %v", dec.Action)
	}
	if dec.Mode != "deny" || dec.Outcome != "denied" {
		t.Fatalf("expected mode=deny outcome=denied, got %s/%s", dec.Mode, dec.Outcome)
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit for ephemeral deny, got %d", n)
	}
}

func TestReregPolicy_EphemeralProofMatchingThumbprint(t *testing.T) {
	database := testutil.SetupReregDB(t)
	testutil.SetEphemeralReregMode(t, database, "proof")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", false, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "Initial")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow for ephemeral node in proof mode with matching thumbprint, got %v", dec.Action)
	}
	if dec.Outcome != "proof_ok" {
		t.Fatalf("expected outcome=proof_ok, got %s", dec.Outcome)
	}
}

func TestReregPolicy_EphemeralProofDifferentThumbprint(t *testing.T) {
	database := testutil.SetupReregDB(t)
	testutil.SetEphemeralReregMode(t, database, "proof")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", false, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "BBB", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject for ephemeral node in proof mode with different thumbprint, got %v", dec.Action)
	}
	if dec.Outcome != "proof_failed" {
		t.Fatalf("expected outcome=proof_failed, got %s", dec.Outcome)
	}
}

func TestReregPolicy_EphemeralWindowClosed(t *testing.T) {
	database := testutil.SetupReregDB(t)
	testutil.SetEphemeralReregMode(t, database, "window")
	past := time.Now().UTC().Add(-1 * time.Hour).Format("2006-01-02 15:04:05")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, past)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject for ephemeral node in window mode with closed window, got %v", dec.Action)
	}
	if dec.Outcome != "window_closed" {
		t.Fatalf("expected outcome=window_closed, got %s", dec.Outcome)
	}
}

func TestReregPolicy_NewNodeNotGated(t *testing.T) {
	database := testutil.SetupReregDB(t)
	// New enrollment (unknown agent_id): no policy.
	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-new", "node-new", "THUMB", "10.0.0.1", true, "Initial")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow for new node, got %v", dec.Action)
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
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject for empty NodeName on an existing node, got %v", dec.Action)
	}
	if dec.Outcome != "empty_node_name" {
		t.Fatalf("expected outcome=empty_node_name, got %s", dec.Outcome)
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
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
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "   ", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject for whitespace NodeName on an existing node, got %v", dec.Action)
	}
	if dec.Outcome != "empty_node_name" {
		t.Fatalf("expected outcome=empty_node_name, got %s", dec.Outcome)
	}
}

// TestReregPolicy_NewNodeEmptyNodeNameStillAllowed: a brand-new enrollment (no
// agent row yet) is NOT subject to the re-registration policy, so an empty
// NodeName there is still allowed (the node is created, not an existing identity
// being replaced). The fix must not break new enrollment.
func TestReregPolicy_NewNodeEmptyNodeNameStillAllowed(t *testing.T) {
	database := testutil.SetupReregDB(t)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-new", "", "THUMB", "10.0.0.1", true, "Initial")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow for new node with empty NodeName, got %v", dec.Action)
	}
}

// TestReregPolicy_ExistingNodeIsAlwaysGated: a pre-enrolled entry of the same name
// does not exempt an existing agent_id from the policy.
func TestReregPolicy_ExistingNodeIsAlwaysGated(t *testing.T) {
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)
	testutil.SeedPersistentAgent(t, database, "TEMP-abc", "node-2", "", "waiting_for_registration", false, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-2", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject, got %v", dec.Action)
	}
}

func TestReregPolicy_ApprovalSameCertificateAllowed(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "approval")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "SAME", "compliant", true, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "same", "10.0.0.1", false, "Initial")
	if dec.Action != ReregAllow || dec.Outcome != "allowed_same_identity" {
		t.Fatalf("expected allowed_same_identity, got %v %s", dec.Action, dec.Outcome)
	}
}

func TestReregPolicy_AllowMode(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "allow")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow in allow mode, got %v", dec.Action)
	}
	if dec.Outcome != "allowed" {
		t.Fatalf("expected outcome=allowed, got %s", dec.Outcome)
	}
}

func TestReregPolicy_ApprovalMode(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "approval")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregPending {
		t.Fatalf("expected pending in approval mode, got %v", dec.Action)
	}
	if dec.Outcome != "pending" {
		t.Fatalf("expected outcome=pending, got %s", dec.Outcome)
	}
}

func TestReregPolicy_ProofMatchingThumbprint(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "proof")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	// The same thumbprint (the previously enrolled key) is accepted.
	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "AAA", "10.0.0.1", false, "Initial")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow in proof mode with matching thumbprint, got %v", dec.Action)
	}
	if dec.Outcome != "proof_ok" {
		t.Fatalf("expected outcome=proof_ok, got %s", dec.Outcome)
	}
}

func TestReregPolicy_ProofDifferentThumbprint(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "proof")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	// A different thumbprint is not proof: reject.
	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "BBB", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject in proof mode with different thumbprint, got %v", dec.Action)
	}
	if dec.Outcome != "proof_failed" {
		t.Fatalf("expected outcome=proof_failed, got %s", dec.Outcome)
	}
}

func TestReregPolicy_WindowOpen(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "window")
	future := time.Now().UTC().Add(4 * time.Hour).Format("2006-01-02 15:04:05")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, future)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregAllow {
		t.Fatalf("expected allow in window mode with open window, got %v", dec.Action)
	}
	if dec.Outcome != "window_open" {
		t.Fatalf("expected outcome=window_open, got %s", dec.Outcome)
	}
}

func TestReregPolicy_WindowClosed(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "window")
	past := time.Now().UTC().Add(-1 * time.Hour).Format("2006-01-02 15:04:05")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, past)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject in window mode with closed window, got %v", dec.Action)
	}
	if dec.Outcome != "window_closed" {
		t.Fatalf("expected outcome=window_closed, got %s", dec.Outcome)
	}
}

func TestReregPolicy_WindowNoWindowSet(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "window")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	dec := ApplyReregistrationPolicy(database, "sqlite", "agent-1", "node-1", "NEW", "10.0.0.1", false, "Initial")
	if dec.Action != ReregReject {
		t.Fatalf("expected reject in window mode with no window, got %v", dec.Action)
	}
	if dec.Outcome != "window_closed" {
		t.Fatalf("expected outcome=window_closed, got %s", dec.Outcome)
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
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	// Deny mode (default): a persistent node cannot re-register.
	body := testutil.ReregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on deny re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_EphemeralDenyRejects(t *testing.T) {
	database := testutil.SetupReregDB(t)
	// Ephemeral policy hardened to deny: a non-persistent node cannot re-register
	// with a different thumbprint.
	testutil.SetEphemeralReregMode(t, database, "deny")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", false, nil)

	body := testutil.ReregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on deny re-registration of ephemeral node, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_ApprovalSetsPending(t *testing.T) {
	database := testutil.SetupReregServerDB(t)
	setReregMode(t, database, "approval")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	body := testutil.ReregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on approval re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	// The node keeps its identity; the one presented is recorded for approval.
	var state, thumb string
	if err := database.QueryRow(`SELECT state, certificate_thumbprint FROM agents WHERE agent_id = ?`, "agent-1").Scan(&state, &thumb); err != nil {
		t.Fatalf("read node: %v", err)
	}
	if state != "compliant" || thumb != "OLD" {
		t.Fatalf("node changed before approval: state=%q thumbprint=%q", state, thumb)
	}
	pending, err := store.GetPendingReregistration(database, "agent-1")
	if err != nil || pending == nil {
		t.Fatalf("expected a recorded request, got %v (err=%v)", pending, err)
	}
	if pending.Thumbprint != "new" {
		t.Fatalf("recorded thumbprint = %q, want new", pending.Thumbprint)
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_ProofMatchingAccepts(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "proof")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	body := testutil.ReregPayload("node-1", "AAA")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on proof-matched re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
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
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, nil)

	// Empty NodeName (omitted AgentInformation) with a NEW thumbprint, naming the
	// existing agent_id in the URL. Under the old behaviour this auto-allowed and
	// replaced the certificate binding.
	body := testutil.ReregPayload("", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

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
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_ProofDifferentRejects(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "proof")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "AAA", "compliant", true, nil)

	body := testutil.ReregPayload("node-1", "BBB")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on proof-mismatch, got %d (body=%s)", w.Code, w.Body.String())
	}
	if n := testutil.CountAuditAction(t, database, "agent.reregistration"); n != 1 {
		t.Fatalf("expected 1 reregistration audit, got %d", n)
	}
}

func TestRegisterHandler_WindowOpenAccepts(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "window")
	future := time.Now().UTC().Add(4 * time.Hour).Format("2006-01-02 15:04:05")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, future)

	body := testutil.ReregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on open window re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(lastAuditDetails(t, database, "agent.reregistration"), "window_open") {
		t.Fatalf("expected window_open outcome, got %q", lastAuditDetails(t, database, "agent.reregistration"))
	}
}

func TestRegisterHandler_WindowClosedRejects(t *testing.T) {
	database := testutil.SetupReregDB(t)
	setReregMode(t, database, "window")
	past := time.Now().UTC().Add(-1 * time.Hour).Format("2006-01-02 15:04:05")
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "compliant", true, past)

	body := testutil.ReregPayload("node-1", "NEW")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, "agent-1", body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on closed window, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestGetDscAction_PendingReregBlocksConfig verifies that a node in
// 'pending_reregistration' does not receive its configuration (#87).
func TestGetDscAction_PendingReregBlocksConfig(t *testing.T) {
	database := testutil.SetupReregDB(t)
	testutil.SeedPersistentAgent(t, database, "agent-1", "node-1", "OLD", "pending_reregistration", true, nil)
	if _, err := database.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, "agent-1", "node-1"); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/agent-1/GetDscAction", strings.NewReader(`{}`))
	req.SetPathValue("node", "agent-1")
	w := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), w, req, "agent-1")

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 (configuration not served) for pending re-registration, got %d (body=%s)", w.Code, w.Body.String())
	}
}
