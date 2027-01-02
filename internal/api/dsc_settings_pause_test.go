package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// A script that sends back the settings that it read must not end a global pause that
// started in the meantime (#140).

func TestSettingsNeverEndAPause(t *testing.T) {
	checkSettingsNeverEndAPause(t, testutil.SetupReregServerDB(t))
}

func TestMSSQL_SettingsNeverEndAPause(t *testing.T) {
	checkSettingsNeverEndAPause(t, testutil.SetupMSSQLReregServerDB(t))
}

func checkSettingsNeverEndAPause(t *testing.T, db *sql.DB) {
	t.Helper()
	call := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		DscSettingsAPIHandler(db)(w, httptest.NewRequest(method, "/api/v1/dsc/settings", strings.NewReader(body)))
		return w
	}
	paused := func() bool {
		t.Helper()
		on, err := store.RolloutPauseSwitch(db)
		if err != nil {
			t.Fatal(err)
		}
		return on
	}

	read := call(http.MethodGet, "").Body.String()
	if !strings.Contains(read, `"group_deployment_paused":false`) {
		t.Fatalf("GET: %s", read)
	}
	testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_paused = 1 WHERE id = 1`)
	sent := strings.Replace(read, `"certificate_renewal_days":30`, `"certificate_renewal_days":45`, 1)
	w := call(http.MethodPut, sent)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"group_deployment_paused":true`) {
		t.Errorf("PUT: %d %s, want the pause in the answer", w.Code, w.Body)
	}
	if !paused() {
		t.Error("the settings ended the pause")
	}
	if got := call(http.MethodGet, "").Body.String(); !strings.Contains(got, `"certificate_renewal_days":45`) {
		t.Errorf("the other settings were not saved: %s", got)
	}

	// The settings can still start it, and this is audited.
	testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_paused = 0 WHERE id = 1`)
	if w := call(http.MethodPut, strings.Replace(read, `"group_deployment_paused":false`, `"group_deployment_paused":true`, 1)); w.Code != http.StatusOK || !paused() {
		t.Errorf("start the pause: %d, paused = %v", w.Code, paused())
	}
	var audited int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'rollout.pause'`).Scan(&audited); err != nil || audited != 1 {
		t.Errorf("%d pauses audited, want 1 (%v)", audited, err)
	}
}

// A pause that cannot be read is an error, not "not paused".
func TestSettingsPauseNotReadable(t *testing.T) {
	db := testutil.SetupReregServerDB(t)
	testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_paused = 'broken' WHERE id = 1`)
	for name, handler := range map[string]http.HandlerFunc{
		"settings": DscSettingsAPIHandler(db),
		"rollout":  RolloutOverviewHandler(store.NewRolloutStore(db, "sqlite")),
	} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusInternalServerError {
			t.Errorf("%s: %d %s, want 500", name, w.Code, fmt.Sprintf("%.200s", w.Body))
		}
	}
}
