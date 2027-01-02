package api

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// setupSamlSettingsDB builds a database with the dsc_settings row plus the
// SEC4/F15 saml_allow_mutable_nameid column and a minimal users table, so the
// settings API can read/write the escape hatch and count the accounts bound with a
// mutable NameID format.
func setupSamlSettingsDB(t *testing.T) *sql.DB {
	t.Helper()
	database := testutil.SetupReregDB(t)
	// testutil.SetupReregDB's dsc_settings predates the saml_allow_mutable_nameid
	// column (it is added by the 2.0.0 migration).
	testutil.MustExec(t, database, `ALTER TABLE dsc_settings ADD COLUMN saml_allow_mutable_nameid INTEGER NOT NULL DEFAULT 0`)
	// The admin token is created by each test (SeedAPIToken creates the users table).
	return database
}

func samlSettingsPutReq(t *testing.T, token string, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	return req
}

// seedAdminWithSamlColumns creates an admin API token and extends the test users
// table with the SAML federation columns (the auth tables lack them).
func seedAdminWithSamlColumns(t *testing.T, database *sql.DB) string {
	t.Helper()
	token := testutil.SeedAPIToken(t, database, "admin")
	testutil.MustExec(t, database, `ALTER TABLE users ADD COLUMN saml_issuer TEXT`)
	testutil.MustExec(t, database, `ALTER TABLE users ADD COLUMN saml_subject TEXT`)
	testutil.MustExec(t, database, `ALTER TABLE users ADD COLUMN saml_subject_format TEXT`)
	return token
}

// TestDscSettingsPut_SamlMutableNameID_AuditedAndAdminSaves verifies SEC4/F15: an
// admin can set saml_allow_mutable_nameid and the change is audited as
// settings.update.
func TestDscSettingsPut_SamlMutableNameID_AuditedAndAdminSaves(t *testing.T) {
	database := setupSamlSettingsDB(t)
	token := seedAdminWithSamlColumns(t, database)

	req := samlSettingsPutReq(t, token, `{"certificate_rotation_enabled":false,"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","default_persistent":true,"registration_validation_mode":"strict","saml_allow_mutable_nameid":true}`)
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 setting the escape hatch on, got %d (body=%s)", w.Code, w.Body.String())
	}
	var on int
	if err := database.QueryRow(`SELECT saml_allow_mutable_nameid FROM dsc_settings WHERE id = 1`).Scan(&on); err != nil {
		t.Fatalf("read saml_allow_mutable_nameid: %v", err)
	}
	if on != 1 {
		t.Fatalf("expected saml_allow_mutable_nameid=1 after save, got %d", on)
	}
	if n := testutil.CountAuditRows(t, database, "settings.update"); n < 1 {
		t.Fatalf("expected a settings.update audit row, got %d", n)
	}
}

// TestDscSettingsPut_SamlMutableNameID_DisableRequiresConfirm verifies SEC4/F15:
// turning the escape hatch OFF while SAML accounts are bound with a mutable
// NameID requires a confirmation count matching the number of affected accounts,
// otherwise the API answers 409 (the change is refused and audited only when
// confirmed).
func TestDscSettingsPut_SamlMutableNameID_DisableRequiresConfirm(t *testing.T) {
	database := setupSamlSettingsDB(t)
	token := seedAdminWithSamlColumns(t, database)
	// The escape hatch is currently ON and a SAML account is bound via a mutable
	// (e-mail) NameID, so turning it off would refuse that account's later logins.
	if _, err := database.Exec(`UPDATE dsc_settings SET saml_allow_mutable_nameid = 1 WHERE id = 1`); err != nil {
		t.Fatalf("seed escape hatch on: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('A','B','a@example.test','x','user','saml','https://idp','bound-1','urn:oasis:names:tc:saml:2.0:nameid-format:emailaddress')`); err != nil {
		t.Fatalf("seed mutable-bound user: %v", err)
	}

	// No confirmation: expect 409 with the count of affected accounts.
	req := samlSettingsPutReq(t, token, `{"certificate_rotation_enabled":false,"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","default_persistent":true,"registration_validation_mode":"strict","saml_allow_mutable_nameid":false,"saml_allow_mutable_confirm_count":0}`)
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 when disabling without confirmation, got %d (body=%s)", w.Code, w.Body.String())
	}
	if body := w.Body.String(); !bytes.Contains([]byte(body), []byte(`"saml_allow_mutable_affected":1`)) {
		t.Fatalf("expected 409 body to report saml_allow_mutable_affected=1, got %s", body)
	}
	// The switch must still be ON (the save is aborted).
	var on int
	if err := database.QueryRow(`SELECT saml_allow_mutable_nameid FROM dsc_settings WHERE id = 1`).Scan(&on); err != nil {
		t.Fatalf("read saml_allow_mutable_nameid after refuse: %v", err)
	}
	if on != 1 {
		t.Fatalf("expected saml_allow_mutable_nameid to remain 1 after a refused disable, got %d", on)
	}

	// Matching confirmation: the change is saved and audited as settings.update.
	req2 := samlSettingsPutReq(t, token, `{"certificate_rotation_enabled":false,"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","default_persistent":true,"registration_validation_mode":"strict","saml_allow_mutable_nameid":false,"saml_allow_mutable_confirm_count":1}`)
	w2 := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 when confirming the disable, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	if err := database.QueryRow(`SELECT saml_allow_mutable_nameid FROM dsc_settings WHERE id = 1`).Scan(&on); err != nil {
		t.Fatalf("read saml_allow_mutable_nameid after confirm: %v", err)
	}
	if on != 0 {
		t.Fatalf("expected saml_allow_mutable_nameid=0 after a confirmed disable, got %d", on)
	}
	if n := testutil.CountAuditRows(t, database, "settings.update"); n < 1 {
		t.Fatalf("expected a settings.update audit row after the confirmed change, got %d", n)
	}
}
