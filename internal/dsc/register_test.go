package dsc

import (
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// testutil.SetupAgentsDB creates an in-memory SQLite DB with the agents table (and the
// agent_configurations table referenced by the foreign key).
func setupAgentsDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	_, err = database.Exec(`CREATE TABLE agents (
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
	)`)
	if err != nil {
		t.Fatalf("create agents table: %v", err)
	}
	return database
}

// TestUpsertAgent_NewNode verifies that a new registration (enrollment) inserts
// the agent with a 'pending_apply' state and the provided certificate.
func TestUpsertAgent_NewNode(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	err := upsertAgent(database, "sqlite", "agent-1", "node-1", "1.0", "Initial", "AAA", "subject", "issuer", "2024-01-01", "2030-01-01", "", "", true, true)
	if err != nil {
		t.Fatalf("upsertAgent new node: %v", err)
	}

	var state, thumbprint string
	err = database.QueryRow(`SELECT state, certificate_thumbprint FROM agents WHERE agent_id = ?`, "agent-1").Scan(&state, &thumbprint)
	if err != nil {
		t.Fatalf("query new node: %v", err)
	}
	if state != "pending_apply" {
		t.Fatalf("expected state 'pending_apply', got %q", state)
	}
	if thumbprint != "AAA" {
		t.Fatalf("expected thumbprint 'AAA', got %q", thumbprint)
	}
}

// TestUpsertAgent_Renewal verifies that a re-registration of an existing agent
// (certificate renewal) refreshes the thumbprint WITHOUT overwriting the state,
// last_communication, has_error_last_report or needs_recompile.
func TestUpsertAgent_Renewal(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	// Existing agent, with an old certificate and a state already in place.
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, state, last_communication, has_error_last_report, needs_recompile) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"agent-1", "node-1", "1.0", "Initial", "OLDTHUMB", "subject", "issuer", "2020-01-01", "2025-01-01", "compliant", "2025-06-01 00:00:00", true, 1); err != nil {
		t.Fatalf("seed existing agent: %v", err)
	}

	// Re-registration with a NEW certificate (renewal).
	err := upsertAgent(database, "sqlite", "agent-1", "node-1", "2.0", "Renewal", "NEWTHUMB", "subject2", "issuer2", "2026-01-01", "2031-01-01", "PEMKEY", "RSA", false, false)
	if err != nil {
		t.Fatalf("upsertAgent renewal: %v", err)
	}

	var thumbprint, state, lastComm string
	var hasError, needsRecompile bool
	err = database.QueryRow(`SELECT certificate_thumbprint, state, last_communication, has_error_last_report, needs_recompile FROM agents WHERE agent_id = ?`, "agent-1").Scan(&thumbprint, &state, &lastComm, &hasError, &needsRecompile)
	if err != nil {
		t.Fatalf("query after renewal: %v", err)
	}
	if thumbprint != "NEWTHUMB" {
		t.Fatalf("expected refreshed thumbprint 'NEWTHUMB', got %q", thumbprint)
	}
	if state != "compliant" {
		t.Fatalf("expected state preserved ('compliant'), got %q", state)
	}
	if !hasError {
		t.Fatalf("expected has_error_last_report preserved (true)")
	}
	if !needsRecompile {
		t.Fatalf("expected needs_recompile preserved (true)")
	}
	if !strings.Contains(lastComm, "2025-06-01") {
		t.Fatalf("expected last_communication preserved, got %q", lastComm)
	}
}

// TestUpsertAgent_StoresPublicKey verifies that the registration /
// re-registration path stores the public key (certificate_public_key) and the
// algorithm (certificate_key_algorithm), and that a re-registration without a key
// keeps the existing value (COALESCE).
//
// NB: the field is fed by clientPublicKeyInfo(r) which reads the key directly from
// the presented TLS cert (r.TLS.PeerCertificates[0].PublicKey) — tested in
// dsc_node_auth_test.go. Here we verify that upsertAgent (the SQL receiver) does
// the storage.
func TestUpsertAgent_StoresPublicKey(t *testing.T) {
	database := testutil.SetupAgentsDB(t)

	// New agent (enrollment): the public key must be inserted.
	if err := upsertAgent(database, "sqlite", "agent-1", "node-1", "1.0", "Initial", "AAA", "subject", "issuer", "2024-01-01", "2030-01-01", "PEMKEY-INITIAL", "RSA", true, true); err != nil {
		t.Fatalf("upsertAgent new node: %v", err)
	}
	var pk, algo string
	if err := database.QueryRow(`SELECT certificate_public_key, certificate_key_algorithm FROM agents WHERE agent_id = ?`, "agent-1").Scan(&pk, &algo); err != nil {
		t.Fatalf("query new node pubkey: %v", err)
	}
	if pk != "PEMKEY-INITIAL" || algo != "RSA" {
		t.Fatalf("expected stored pubkey PEMKEY-INITIAL/RSA, got %q/%q", pk, algo)
	}

	// Re-registration with a NEW key: the value is refreshed.
	if err := upsertAgent(database, "sqlite", "agent-1", "node-1", "2.0", "Renewal", "NEWTHUMB", "subject2", "issuer2", "2026-01-01", "2031-01-01", "PEMKEY-NEW", "RSA", false, false); err != nil {
		t.Fatalf("upsertAgent renewal: %v", err)
	}
	if err := database.QueryRow(`SELECT certificate_public_key, certificate_key_algorithm FROM agents WHERE agent_id = ?`, "agent-1").Scan(&pk, &algo); err != nil {
		t.Fatalf("query after renewal pubkey: %v", err)
	}
	if pk != "PEMKEY-NEW" || algo != "RSA" {
		t.Fatalf("expected refreshed pubkey PEMKEY-NEW/RSA, got %q/%q", pk, algo)
	}

	// Re-registration without a key (""): the existing value is kept.
	if err := upsertAgent(database, "sqlite", "agent-1", "node-1", "3.0", "Renewal", "THUMB3", "subject3", "issuer3", "2027-01-01", "2032-01-01", "", "", false, false); err != nil {
		t.Fatalf("upsertAgent renewal no key: %v", err)
	}
	if err := database.QueryRow(`SELECT certificate_public_key, certificate_key_algorithm FROM agents WHERE agent_id = ?`, "agent-1").Scan(&pk, &algo); err != nil {
		t.Fatalf("query after no-key renewal pubkey: %v", err)
	}
	if pk != "PEMKEY-NEW" || algo != "RSA" {
		t.Fatalf("expected pubkey preserved PEMKEY-NEW/RSA, got %q/%q", pk, algo)
	}
}

// TestUpsertAgent_Renewal_UnknownAgent verifies that an UPDATE on a nonexistent
// agent does not cause an error (0 rows affected), without regression.
func TestUpsertAgent_Renewal_UnknownAgent(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	err := upsertAgent(database, "sqlite", "ghost", "node-x", "1.0", "Initial", "THUMB", "subject", "issuer", "2024-01-01", "2030-01-01", "", "", false, false)
	if err != nil {
		t.Fatalf("upsertAgent on missing agent should not error, got: %v", err)
	}
}

// TestUpsertAgent_Renewal_ClearsForceRotation verifies that a re-registration
// (certificate renewal) clears the force_cert_rotation flag: the node presented a
// new certificate, so the admin's "ASAP" request is satisfied.
func TestUpsertAgent_Renewal_ClearsForceRotation(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, force_cert_rotation) VALUES (?, ?, ?, ?, ?)`,
		"agent-1", "node-1", "OLDTHUMB", "compliant", 1); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	if err := upsertAgent(database, "sqlite", "agent-1", "node-1", "2.0", "Renewal", "NEWTHUMB", "subject2", "issuer2", "2026-01-01", "2031-01-01", "PEMKEY", "RSA", false, false); err != nil {
		t.Fatalf("upsertAgent renewal: %v", err)
	}

	var force int
	if err := database.QueryRow(`SELECT force_cert_rotation FROM agents WHERE agent_id = ?`, "agent-1").Scan(&force); err != nil {
		t.Fatalf("read force_cert_rotation: %v", err)
	}
	if force != 0 {
		t.Fatalf("expected force_cert_rotation cleared after re-registration, got %d", force)
	}
}

// TestUpsertAgent_Renewal_MarksNeedsRecompile verifies that a re-registration
// which REPLACES the certificate (thumbprint changed) marks the agent
// needs_recompile=1. The compiled MOF is encrypted with the previous
// certificate, so it must be recompiled with the new one.
func TestUpsertAgent_Renewal_MarksNeedsRecompile(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, needs_recompile) VALUES (?, ?, ?, ?, 0)`,
		"agent-1", "node-1", "OLDTHUMB", "compliant"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	if err := upsertAgent(database, "sqlite", "agent-1", "node-1", "2.0", "Renewal", "NEWTHUMB", "subject2", "issuer2", "2026-01-01", "2031-01-01", "PEMKEY", "RSA", false, false); err != nil {
		t.Fatalf("upsertAgent renewal: %v", err)
	}

	var needs int
	if err := database.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, "agent-1").Scan(&needs); err != nil {
		t.Fatalf("read needs_recompile: %v", err)
	}
	if needs != 1 {
		t.Fatalf("expected needs_recompile=1 after certificate replacement, got %d", needs)
	}
}

// TestUpsertAgent_Renewal_SameCertPreservesNeedsRecompile verifies that a
// re-registration that re-sends the SAME certificate (a metadata refresh, not a
// replacement) does NOT force needs_recompile=1: it preserves the current value.
func TestUpsertAgent_Renewal_SameCertPreservesNeedsRecompile(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, needs_recompile) VALUES (?, ?, ?, ?, 0)`,
		"agent-1", "node-1", "SAMETHUMB", "compliant"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	if err := upsertAgent(database, "sqlite", "agent-1", "node-1", "2.0", "Renewal", "samethumb", "subject2", "issuer2", "2026-01-01", "2031-01-01", "PEMKEY", "RSA", false, false); err != nil {
		t.Fatalf("upsertAgent renewal: %v", err)
	}

	var needs int
	if err := database.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, "agent-1").Scan(&needs); err != nil {
		t.Fatalf("read needs_recompile: %v", err)
	}
	if needs != 0 {
		t.Fatalf("expected needs_recompile preserved (0) when the certificate is unchanged, got %d", needs)
	}
}

// --- R16: a quarantined node must not be compiled at enrollment ---

func TestShouldCompileOnEnrollment_Quarantined_False(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	// The membership tables make IsAgentQuarantined resolvable; a brand-new node
	// carries no tag, so it is quarantined (R3).
	testutil.SeedMembershipForTagTest(t, database)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, "agent-1", "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if shouldCompileOnEnrollment(database, "agent-1") {
		t.Fatalf("expected NO compile on enrollment for a quarantined node")
	}
}

func TestShouldCompileOnEnrollment_Tagged_True(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.SeedMembershipForTagTest(t, database)
	if _, err := database.Exec(`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT, tag_value TEXT)`); err != nil {
		t.Fatalf("create agent_tags: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, "agent-1", "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	// environment=prod matches the seeded RingA tag rule → the node is classifiable.
	if _, err := database.Exec(`INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`, "agent-1", "environment", "prod"); err != nil {
		t.Fatalf("seed tag: %v", err)
	}
	if !shouldCompileOnEnrollment(database, "agent-1") {
		t.Fatalf("expected compile on enrollment for a classifiable node")
	}
}
