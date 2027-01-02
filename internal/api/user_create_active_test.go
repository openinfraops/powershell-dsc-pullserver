package api

import (
	"database/sql"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The state of a new account can be given as in PUT /api/v1/users/{id}, with a boolean.

func TestCreateUserActive(t *testing.T) { checkCreateUserActive(t, testutil.SetupReregServerDB) }

func TestMSSQL_CreateUserActive(t *testing.T) {
	checkCreateUserActive(t, testutil.SetupMSSQLReregServerDB)
}

func checkCreateUserActive(t *testing.T, setup func(*testing.T) *sql.DB) {
	db := setup(t)
	for i, c := range []struct {
		field  string
		active int
	}{
		{`,"is_active":true`, 1}, {`,"is_active":"1"`, 1}, {`,"is_active":"true"`, 1}, {`,"is_active":1`, 1},
		{`,"is_active":false`, 0}, {`,"is_active":"0"`, 0}, {`,"is_active":null`, 0}, {``, 0},
	} {
		email := fmt.Sprintf("state%d@create.local", i)
		w := httptest.NewRecorder()
		CreateUserHandler(db)(w, httptest.NewRequest("POST", "/", strings.NewReader(
			`{"first_name":"Ann","last_name":"Lee","email":"`+email+`","password":"a much longer one 7","role":"readonly"`+c.field+`}`)))
		if w.Code != 200 {
			t.Errorf("%q: %d %s", c.field, w.Code, w.Body)
			continue
		}
		if n := countRows(t, db, `SELECT COUNT(*) FROM users WHERE email = ? AND is_active = 1`, email); n != c.active {
			t.Errorf("%q: active = %d, want %d", c.field, n, c.active)
		}
	}
}
