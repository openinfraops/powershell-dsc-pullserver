package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// C15: the exact payload of the DSC settings page must not reset what it does not know.
func TestDscSettingsPut_MissingFieldsKeepCurrentValues(t *testing.T) {
	database := setupMigratedAPI(t)
	testutil.MustExec(t, database, `UPDATE dsc_settings SET quarantine_enabled = 1, group_deployment_paused = 1, rollout_membership_refresh_batch = 77, saml_allow_mutable_nameid = 1 WHERE id = 1`)
	token := testutil.SeedAPIToken(t, database, "admin")
	req := httptest.NewRequest(http.MethodPut, "/api/v1/dsc/settings", bytes.NewReader([]byte(`{"certificate_rotation_enabled":false,"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","registration_validation_mode":"strict","group_deployment_enabled":true,"default_persistent":true}`)))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	w := httptest.NewRecorder()
	DscSettingsAPIHandler(database)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body.String())
	}
	s, err := store.GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	paused, err := store.RolloutPauseSwitch(database)
	if err != nil {
		t.Fatal(err)
	}
	if !s.QuarantineEnabled || !s.SamlAllowMutableNameID || !paused || store.RolloutMembershipRefreshBatch(database) != 77 {
		t.Fatalf("a missing field was reset: quarantine=%v saml=%v paused=%v batch=%d", s.QuarantineEnabled, s.SamlAllowMutableNameID, paused, store.RolloutMembershipRefreshBatch(database))
	}
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'quarantine.enable'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("quarantine.enable audited %d time(s) although nothing changed", n)
	}
}

// C6: the dashboard counters add up to the number of nodes outside the trash.
func TestDashboardTilesSumToNodeCount(t *testing.T) {
	database := setupMigratedAPI(t)
	for _, q := range []string{
		`INSERT INTO configuration_model (name, uploaded_by, mof_file, mof_sha256) VALUES ('cfg', 'x', 'm', 'NEW')`,
		`INSERT INTO agents (agent_id, node_name, state, applied_config_checksum, config_apply_state) VALUES ('ok','n1','Success','NEW','applied'), ('oldfail','n2','Failure','OLD','pending'), ('republished','n3','pending_apply','NEW','applied'), ('none','n4','Success','','unknown'), ('pre','n5','waiting_for_registration','','unknown')`,
		`INSERT INTO agents (agent_id, node_name, state, deleted_at) VALUES ('trash','n6','Success','2026-01-01')`,
		`INSERT INTO agent_configurations (agent_id, configuration_name) SELECT agent_id, 'cfg' FROM agents WHERE agent_id <> 'none'`,
	} {
		testutil.MustExec(t, database, q)
	}
	w := httptest.NewRecorder()
	GetAgentsHandler(database)(w, httptest.NewRequest(http.MethodGet, "/api/v1/agents?stats", nil))
	var body map[string]int
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	sum := 0
	for _, s := range store.AllDeploymentStatuses {
		sum += body["deployment_"+s]
	}
	if sum != 5 || body["deployment_up_to_date"] != 2 || body["deployment_pending"] != 1 || body["deployment_unknown"] != 1 || body["deployment_not_enrolled"] != 1 {
		t.Fatalf("counters = %v, want 5 nodes in total", body)
	}
}
