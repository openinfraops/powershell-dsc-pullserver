package api

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestDeleteConfigurationModelHandler_RefusesInUseNameDifferingByCase verifies
// that a configuration linked to a node cannot be deleted when the node's
// configuration_name differs from the stored name only by case. Configuration
// names are matched case-insensitively elsewhere in the server, so the
// in-use check on delete must be case-insensitive too (SQLite's plain "="
// is case-sensitive).
func TestDeleteConfigurationModelHandler_RefusesInUseNameDifferingByCase(t *testing.T) {
	database := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, database, false)
	token := testutil.SeedAPIToken(t, database, "admin")

	res, err := database.Exec(
		`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('dc01', 'admin', ?)`,
		[]byte("mof-content"))
	if err != nil {
		t.Fatalf("seed configuration_model: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last id: %v", err)
	}
	testutil.MustExec(t, database,
		`INSERT INTO agents (agent_id, node_name, state) VALUES ('a1', 'NODE-a1', 'Success')`)
	testutil.MustExec(t, database,
		`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a1', 'DC01')`)

	req := httptest.NewRequest(http.MethodDelete,
		"/api/v1/configuration_models/"+strconv.FormatInt(id, 10), nil)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	DeleteConfigurationModelHandler(database)(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a configuration in use under a differently-cased name, got %d (body: %s)",
			rec.Code, rec.Body.String())
	}
	var count int
	if err := database.QueryRow(
		`SELECT COUNT(*) FROM configuration_model WHERE id = ?`, id).Scan(&count); err != nil {
		t.Fatalf("count configuration_model: %v", err)
	}
	if count != 1 {
		t.Fatalf("configuration was deleted while in use: %d rows remain", count)
	}
}
