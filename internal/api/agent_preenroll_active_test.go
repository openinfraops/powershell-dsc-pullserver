package api

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The name of an active node cannot be pre-enrolled: the old node goes to the trash first.

func TestPreEnrolTheNameOfAnActiveNode(t *testing.T) {
	checkPreEnrolActiveName(t, testutil.SetupReregServerDB(t))
}

func TestMSSQL_PreEnrolTheNameOfAnActiveNode(t *testing.T) {
	checkPreEnrolActiveName(t, testutil.SetupMSSQLReregServerDB(t))
}

func checkPreEnrolActiveName(t *testing.T, db *sql.DB) {
	t.Helper()
	t.Cleanup(func() { service.WaitForCompiles(5 * time.Second) })
	testutil.MustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role) VALUES ('A', 'B', 'admin@pre.local', 'x', 'admin')`)
	var userID int64
	if err := db.QueryRow(`SELECT id FROM users WHERE email = 'admin@pre.local'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	token, err := store.GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.StoreAPIToken(db, userID, token, "test", store.APITokenEnd(365)); err != nil {
		t.Fatal(err)
	}
	preEnrol := func(name string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/v1/agents/preenroll", strings.NewReader(`{"node_name":"`+name+`","tags":[{"key":"env","value":"prod"}]}`))
		r.Header.Set("Authorization", "Token "+token)
		w := httptest.NewRecorder()
		PreEnrollAgentHandler(db)(w, r)
		return w
	}
	count := func(query string) (n int) {
		t.Helper()
		if err := db.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('active', 'Srv01')`)
	for _, name := range []string{"Srv01", "SRV01", " srv01 "} {
		if w := preEnrol(name); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "trash") {
			t.Errorf("%q: %d %s, want 409 with what to do", name, w.Code, w.Body)
		}
	}
	if n := count(`SELECT COUNT(*) FROM agents`) + count(`SELECT COUNT(*) FROM agent_tags`); n != 1 {
		t.Errorf("a refused pre-enrolment left %d rows", n-1)
	}

	// The old node goes to the trash: its name is free.
	testutil.MustExec(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = 'active'`, store.NowValue(config.Current.Database.Driver))
	for _, step := range []string{"free name", "again"} {
		if w := preEnrol("SRV01"); w.Code != http.StatusOK {
			t.Errorf("%s: %d %s", step, w.Code, w.Body)
		}
	}
}
