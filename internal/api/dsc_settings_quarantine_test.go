package api

import (
	"bytes"
	"context"
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"testing"
)

// setupQuarantineSettingsDB builds a database with a full dsc_settings row (as
// testutil.SetupReregDB does) plus the F2 quarantine_enabled column and the deployment
// membership tables, so the settings API can both read settings and compute the
// "would quarantine" count for the enable-confirmation gate.
func setupQuarantineSettingsDB(t *testing.T) *sql.DB {
	t.Helper()
	database := testutil.SetupReregDB(t)
	// testutil.SetupReregDB's dsc_settings predates the quarantine_enabled column.
	testutil.MustExec(t, database, `ALTER TABLE dsc_settings ADD COLUMN quarantine_enabled INTEGER NOT NULL DEFAULT 0`)
	for _, s := range []string{
		`CREATE TABLE agent_group_assignments (agent_id TEXT, group_id INTEGER, reason TEXT, forced_by TEXT, forced_at TIMESTAMP)`,
		`CREATE TABLE deployment_groups (id INTEGER PRIMARY KEY, name TEXT, position INTEGER)`,
		`CREATE TABLE group_rules (id INTEGER PRIMARY KEY, group_id INTEGER, match_on TEXT, name_pattern TEXT, tag_key TEXT, tag_value TEXT, priority INTEGER, enabled INTEGER)`,
		`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT, tag_value TEXT, PRIMARY KEY (agent_id, tag_key, tag_value))`,
	} {
		testutil.MustExec(t, database, s)
	}
	return database
}

// TestDscSettingsPut_EnableQuarantine_RequiresConfirm verifies the F2 safety
// gate: turning the quarantine switch ON when it would quarantine active nodes
// requires a confirmation count that matches the number of affected nodes,
// otherwise the API answers 409 (Conflict).
func TestDscSettingsPut_EnableQuarantine_RequiresConfirm(t *testing.T) {
	database := setupQuarantineSettingsDB(t)
	// A tagless active node: it would be quarantined on enable.
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, deleted_at) VALUES ('agent-q', 'NODE', NULL)`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	token := testutil.SeedAPIToken(t, database, "admin")

	// No confirmation: expect 409 with the count of would-quarantine nodes.
	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings",
		bytes.NewReader([]byte(`{"certificate_rotation_enabled":false,"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","default_persistent":true,"registration_validation_mode":"strict","quarantine_enabled":true,"quarantine_confirm_count":0}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 when enabling quarantine without confirmation, got %d (body=%s)", w.Code, w.Body.String())
	}
	if body := w.Body.String(); !bytes.Contains([]byte(body), []byte(`"would_quarantine":1`)) {
		t.Fatalf("expected 409 body to report would_quarantine=1, got %s", body)
	}
	// The switch must still be OFF (the save is aborted).
	var on int
	if err := database.QueryRow(`SELECT quarantine_enabled FROM dsc_settings WHERE id = 1`).Scan(&on); err != nil {
		t.Fatal(err)
	}
	if on != 0 {
		t.Fatalf("expected quarantine_enabled to remain 0 after a refused enable, got %d", on)
	}
}

// TestDscSettingsPut_EnableQuarantine_WithConfirm verifies that, with a matching
// confirmation count, enabling the switch saves it and recomputes membership so a
// tagless node is quarantined immediately.
func TestDscSettingsPut_EnableQuarantine_WithConfirm(t *testing.T) {
	database := setupQuarantineSettingsDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, quarantined, effective_group_id, deleted_at) VALUES ('agent-q', 'NODE', 0, NULL, NULL)`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	token := testutil.SeedAPIToken(t, database, "admin")

	// Confirmation matches the single would-quarantine node.
	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings",
		bytes.NewReader([]byte(`{"certificate_rotation_enabled":false,"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","default_persistent":true,"registration_validation_mode":"strict","quarantine_enabled":true,"quarantine_confirm_count":1}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 when confirming the enable, got %d (body=%s)", w.Code, w.Body.String())
	}
	var on int
	if err := database.QueryRow(`SELECT quarantine_enabled FROM dsc_settings WHERE id = 1`).Scan(&on); err != nil {
		t.Fatal(err)
	}
	if on != 1 {
		t.Fatalf("expected quarantine_enabled=1 after a confirmed enable, got %d", on)
	}
	// The tagless node must now be quarantined (membership recomputed on enable).
	var q int
	if err := database.QueryRow(`SELECT quarantined FROM agents WHERE agent_id = ?`, "agent-q").Scan(&q); err != nil {
		t.Fatal(err)
	}
	if q != 1 {
		t.Fatalf("expected the tagless node to be quarantined after enable, got quarantined=%d", q)
	}
}
