package api

import (
	"context"
	"database/sql"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The first name of an account is a free text: it must not take the actions of another one.

func TestAuditActor(t *testing.T) { checkAuditActor(t, testutil.SetupReregServerDB(t)) }

func TestMSSQL_AuditActor(t *testing.T) { checkAuditActor(t, testutil.SetupMSSQLReregServerDB(t)) }

func checkAuditActor(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, u := range [][2]string{{"real@actor.local", "first@actor.local"}, {"Ann", "real@actor.local"}, {"real@actor.local", "last@actor.local"}} {
		testutil.MustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, 'x', ?, 'x', 'admin', 1)`, u[0], u[1])
	}
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), "userId", "real@actor.local"))
	if got := currentUserEmail(r, db); got != "real@actor.local" {
		t.Errorf("actor = %s, want real@actor.local", got)
	}
}
