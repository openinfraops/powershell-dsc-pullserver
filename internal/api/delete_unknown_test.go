package api

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// Deleting a module or a configuration that does not exist answers 404. A real error of
// the database still answers 500 (#144).

func TestDeleteUnknownAnswers404(t *testing.T) {
	checkDeleteUnknown(t, testutil.SetupReregServerDB(t))
}

func TestMSSQL_DeleteUnknownAnswers404(t *testing.T) {
	checkDeleteUnknown(t, testutil.SetupMSSQLReregServerDB(t))
}

func checkDeleteUnknown(t *testing.T, db *sql.DB) {
	t.Helper()
	testutil.MustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role) VALUES ('A', 'B', 'admin@delete.local', 'x', 'admin')`)
	var userID int64
	if err := db.QueryRow(`SELECT id FROM users WHERE email = 'admin@delete.local'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	token, err := store.GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.StoreAPIToken(db, userID, token, "test", store.APITokenEnd(365)); err != nil {
		t.Fatal(err)
	}

	routes := []struct {
		name, path string
		handler    http.HandlerFunc
	}{
		{"module", "/api/v1/modules/delete?id=999", ModuleDeleteHandler(db)},
		{"configuration", "/api/v1/configuration_models?id=999", DeleteConfigurationModelHandler(db)},
		{"configuration in the path", "/api/v1/configuration_models/999", DeleteConfigurationModelHandler(db)},
	}
	checkAll := func(step string, want int) {
		t.Helper()
		for _, route := range routes {
			r := httptest.NewRequest(http.MethodDelete, route.path, nil)
			r.Header.Set("Authorization", "Token "+token)
			w := httptest.NewRecorder()
			route.handler(w, r)
			if w.Code != want {
				t.Errorf("%s, %s: %d %q, want %d", step, route.name, w.Code, w.Body.String(), want)
			}
		}
		if n := testutil.CountAuditAction(t, db, "delete"); n != 0 {
			t.Errorf("%s: %d deletions in the audit, want none", step, n)
		}
	}

	checkAll("unknown id", http.StatusNotFound)
	// Without the tables, the server fails: this is not an unknown id.
	testutil.MustExec(t, db, `DROP TABLE modules`)
	testutil.MustExec(t, db, `DROP TABLE configuration_model`)
	checkAll("database error", http.StatusInternalServerError)
}
