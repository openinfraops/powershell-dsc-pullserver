package api

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestPersistentRuleApplyHandler verifies the "persistent" name rule (#2) via the
// admin endpoint: dry-run (preview without writes) then real application.
func TestPersistentRuleApplyHandler(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	if _, err := database.Exec(`UPDATE dsc_settings SET persistent_name_regex = ? WHERE id = 1`, `^prod-`); err != nil {
		t.Fatalf("set persistent_name_regex: %v", err)
	}
	seed := []struct {
		id, name   string
		persistent int
	}{
		{"a1", "prod-web-01", 0},
		{"a2", "prod-db-01", 0},
		{"a3", "dev-web-01", 0},
		{"a4", "prod-cache-01", 1}, // already persistent: must not be re-counted or modified
	}
	for _, s := range seed {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, persistent, deleted_at) VALUES (?, ?, ?, NULL)`, s.id, s.name, s.persistent); err != nil {
			t.Fatalf("seed agent %s: %v", s.id, err)
		}
	}

	// --- dry-run: count only, no writes ---
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": true}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	PersistentRuleApplyHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on dry-run, got %d (body=%s)", w.Code, w.Body.String())
	}
	var res struct{ Matched, Applied int }
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal dry-run response: %v (body=%s)", err, w.Body.String())
	}
	if res.Matched != 2 || res.Applied != 0 {
		t.Fatalf("expected dry-run matched=2 applied=0, got %+v", res)
	}
	var persistentCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE persistent = 1`).Scan(&persistentCount); err != nil {
		t.Fatal(err)
	}
	if persistentCount != 1 {
		t.Fatalf("expected 1 persistent after dry-run, got %d", persistentCount)
	}

	// --- real application ---
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": false}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w = httptest.NewRecorder()
	PersistentRuleApplyHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on apply, got %d (body=%s)", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal apply response: %v (body=%s)", err, w.Body.String())
	}
	if res.Matched != 2 || res.Applied != 2 {
		t.Fatalf("expected apply matched=2 applied=2, got %+v", res)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE persistent = 1`).Scan(&persistentCount); err != nil {
		t.Fatal(err)
	}
	if persistentCount != 3 {
		t.Fatalf("expected 3 persistent after apply, got %d", persistentCount)
	}
	if n := testutil.CountAuditAction(t, database, "agent.persistent_rule_apply"); n != 1 {
		t.Fatalf("expected 1 persistent_rule_apply audit, got %d", n)
	}
}

// TestPersistentRuleApplyHandler_NoRule verifies that the endpoint refuses to act
// when no rule is configured (neither in the DB nor provided in the body).
func TestPersistentRuleApplyHandler_NoRule(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": true}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	PersistentRuleApplyHandler(database)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when no rule configured, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestDscSettingsPut_InvalidRegex verifies that PUT /api/v1/dsc/settings rejects a
// name rule that is not a valid regex.
func TestDscSettingsPut_InvalidRegex(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")

	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings",
		bytes.NewReader([]byte(`{"certificate_rotation_enabled":true,"certificate_renewal_days":30,"reregistration_mode":"deny","default_persistent":true,"persistent_name_regex":"[unclosed"}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid regex, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestDscSettingsPut_InvalidValidationMode verifies that PUT /api/v1/dsc/settings
// rejects an unknown registration_validation_mode (must be lax or strict).
func TestDscSettingsPut_InvalidValidationMode(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")

	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings",
		bytes.NewReader([]byte(`{"certificate_rotation_enabled":false,"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","default_persistent":true,"registration_validation_mode":"bogus"}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid registration_validation_mode, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestDscSettingsPut_ValidValidationMode verifies that PUT /api/v1/dsc/settings
// accepts lax/strict and persists the value (round-trips through GET).
func TestDscSettingsPut_ValidValidationMode(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")

	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings",
		bytes.NewReader([]byte(`{"certificate_rotation_enabled":false,"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","default_persistent":true,"registration_validation_mode":"lax"}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid registration_validation_mode, got %d (body=%s)", w.Code, w.Body.String())
	}

	// Round-trip: GET returns the persisted value.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/dsc/settings", nil)
	getReq.Header.Set("Authorization", "Token "+token)
	getReq = getReq.WithContext(context.WithValue(getReq.Context(), "userId", "admin@example.com"))
	getW := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(getW, getReq)
	if getW.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET, got %d (body=%s)", getW.Code, getW.Body.String())
	}
	var got DscSettingsDTO
	if err := json.Unmarshal(getW.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal GET response: %v", err)
	}
	if got.RegistrationValidationMode != "lax" {
		t.Fatalf("expected persisted registration_validation_mode 'lax', got %q", got.RegistrationValidationMode)
	}
}

// TestNonPersistentRuleApplyHandler verifies the "non-persistent" name rule (#2)
// via the admin endpoint: dry-run (preview without writes) then real application.
func TestNonPersistentRuleApplyHandler(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")
	if _, err := database.Exec(`UPDATE dsc_settings SET non_persistent_name_regex = ? WHERE id = 1`, `^(dev|test)-`); err != nil {
		t.Fatalf("set non_persistent_name_regex: %v", err)
	}
	seed := []struct {
		id, name   string
		persistent int
	}{
		{"a1", "dev-web-01", 1},
		{"a2", "test-db-01", 1},
		{"a3", "prod-web-01", 1},
		{"a4", "dev-cache-01", 0}, // already non-persistent: must not be re-counted or modified
	}
	for _, s := range seed {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, persistent, deleted_at) VALUES (?, ?, ?, NULL)`, s.id, s.name, s.persistent); err != nil {
			t.Fatalf("seed agent %s: %v", s.id, err)
		}
	}

	// --- dry-run: count only, no writes ---
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/non-persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": true}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	NonPersistentRuleApplyHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on dry-run, got %d (body=%s)", w.Code, w.Body.String())
	}
	var res struct{ Matched, Applied int }
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal dry-run response: %v (body=%s)", err, w.Body.String())
	}
	if res.Matched != 2 || res.Applied != 0 {
		t.Fatalf("expected dry-run matched=2 applied=0, got %+v", res)
	}
	var persistentCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE persistent = 1`).Scan(&persistentCount); err != nil {
		t.Fatal(err)
	}
	if persistentCount != 3 {
		t.Fatalf("expected 3 persistent after dry-run, got %d", persistentCount)
	}

	// --- real application ---
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/non-persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": false}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w = httptest.NewRecorder()
	NonPersistentRuleApplyHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on apply, got %d (body=%s)", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal apply response: %v (body=%s)", err, w.Body.String())
	}
	if res.Matched != 2 || res.Applied != 2 {
		t.Fatalf("expected apply matched=2 applied=2, got %+v", res)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE persistent = 1`).Scan(&persistentCount); err != nil {
		t.Fatal(err)
	}
	if persistentCount != 1 {
		t.Fatalf("expected 1 persistent after apply, got %d", persistentCount)
	}
	if n := testutil.CountAuditAction(t, database, "agent.non_persistent_rule_apply"); n != 1 {
		t.Fatalf("expected 1 non_persistent_rule_apply audit, got %d", n)
	}
}

// TestNonPersistentRuleApplyHandler_NoRule verifies that the endpoint refuses to
// act when no non-persistent rule is configured (neither in the DB nor in the
// body).
func TestNonPersistentRuleApplyHandler_NoRule(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/non-persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": true}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	NonPersistentRuleApplyHandler(database)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when no rule configured, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestDscSettingsPut_InvalidNonPersistentRegex verifies that PUT
// /api/v1/dsc/settings rejects a non-persistent name rule that is not a valid
// regex.
func TestDscSettingsPut_InvalidNonPersistentRegex(t *testing.T) {
	database := testutil.SetupReregDB(t)
	token := testutil.SeedAPIToken(t, database, "admin")

	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings",
		bytes.NewReader([]byte(`{"certificate_rotation_enabled":true,"certificate_renewal_days":30,"reregistration_mode":"deny","default_persistent":true,"non_persistent_name_regex":"[unclosed"}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid non-persistent regex, got %d (body=%s)", w.Code, w.Body.String())
	}
}
