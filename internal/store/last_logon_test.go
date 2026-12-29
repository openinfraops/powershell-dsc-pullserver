package store

import "testing"

// A request made with an API token does not read config.json: there is none here (#10).
func TestTouchLastLogon_WithoutConfigFile(t *testing.T) {
	t.Setenv("DSC_CONFIG", t.TempDir()+"/absent.json")
	db := setupRolloutDB(t)
	mustExecStore(t, db, `INSERT INTO users (id, first_name, last_name, email, password_hash) VALUES (99, 'T', 'K', 'token@example.com', 'x')`)
	if err := TouchLastLogon(db, 99); err != nil {
		t.Fatal(err)
	}
	var date string
	if err := db.QueryRow(`SELECT COALESCE(CAST(last_logon_date AS TEXT), '') FROM users WHERE id = 99`).Scan(&date); err != nil || date == "" {
		t.Errorf("last_logon_date = %q (%v)", date, err)
	}
}
