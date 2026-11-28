package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestPersistentRuleApplyHandler vérifie la règle de nom « persistant » (#2) via
// l'endpoint admin : dry-run (aperçu sans écriture) puis application réelle.
func TestPersistentRuleApplyHandler(t *testing.T) {
	database := setupReregDB(t)
	token := seedAPIToken(t, database, "admin")
	if _, err := database.Exec(`UPDATE dsc_settings SET persistent_name_regex = ? WHERE id = 1`, `^prod-`); err != nil {
		t.Fatalf("set persistent_name_regex: %v", err)
	}
	seed := []struct{ id, name string; persistent int }{
		{"a1", "prod-web-01", 0},
		{"a2", "prod-db-01", 0},
		{"a3", "dev-web-01", 0},
		{"a4", "prod-cache-01", 1}, // déjà persistant : ne doit pas être re-compté ni modifié
	}
	for _, s := range seed {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, persistent, deleted_at) VALUES (?, ?, ?, NULL)`, s.id, s.name, s.persistent); err != nil {
			t.Fatalf("seed agent %s: %v", s.id, err)
		}
	}

	// --- dry-run : compte seulement, aucune écriture ---
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": true}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	PersistentRuleApplyHandler(w, req)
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

	// --- application réelle ---
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": false}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w = httptest.NewRecorder()
	PersistentRuleApplyHandler(w, req)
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
	if n := countAuditAction(t, database, "agent.persistent_rule_apply"); n != 1 {
		t.Fatalf("expected 1 persistent_rule_apply audit, got %d", n)
	}
}

// TestPersistentRuleApplyHandler_NoRule vérifie que l'endpoint refuse d'agir
// quand aucune règle n'est configurée (ni en base, ni fournie dans le corps).
func TestPersistentRuleApplyHandler_NoRule(t *testing.T) {
	database := setupReregDB(t)
	token := seedAPIToken(t, database, "admin")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/dsc/settings/persistent-rule/apply", bytes.NewReader([]byte(`{"dry_run": true}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	PersistentRuleApplyHandler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when no rule configured, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestDscSettingsPut_InvalidRegex vérifie que PUT /api/v1/dsc/settings rejette
// une règle de nom qui n'est pas une regex valide.
func TestDscSettingsPut_InvalidRegex(t *testing.T) {
	database := setupReregDB(t)
	token := seedAPIToken(t, database, "admin")

	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings",
		bytes.NewReader([]byte(`{"certificate_rotation_enabled":true,"certificate_renewal_days":30,"reregistration_mode":"deny","default_persistent":true,"persistent_name_regex":"[unclosed"}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid regex, got %d (body=%s)", w.Code, w.Body.String())
	}
}
