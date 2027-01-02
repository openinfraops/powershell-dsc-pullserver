package store

import (
	"database/sql"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

func TestMSSQL_UserSessions(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })
	checkUserSessions(t, db)
}

func TestUserSessions(t *testing.T) {
	db := openTestSQLite(t)
	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	checkUserSessions(t, db)
}

// checkUserSessions runs the life of console sessions on either engine.
func checkUserSessions(t *testing.T, db *sql.DB) {
	t.Helper()
	uid, err := InsertReturningID(db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)`,
		"a", "b", "session@example.test", "x", "admin", true)
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(uid, 10)
	// Another administrator, so that the first one can be disabled and deleted.
	if _, err := InsertReturningID(db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)`,
		"c", "d", "other@example.test", "x", "admin", true); err != nil {
		t.Fatal(err)
	}
	if err := StoreAPIToken(db, uid, "plain-token", "t", APITokenEnd(365)); err != nil {
		t.Fatal(err)
	}
	open := func(end time.Time) string {
		t.Helper()
		s, err := CreateUserSession(db, uid, "", end)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := func(what, s string, exists bool) {
		t.Helper()
		a, err := GetSessionAccount(db, s)
		if exists && (err != nil || a != (SessionAccount{UserID: uid, Email: "session@example.test", Role: "admin", Active: true})) {
			t.Fatalf("%s: %+v, %v", what, a, err)
		}
		if !exists && !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("%s: err = %v, want no session", what, err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	later := time.Now().Add(time.Hour)
	old := open(time.Now().Add(-time.Minute))
	first, second := open(later), open(later)
	want("past its end", old, false)
	want("first", first, true)
	must(EndUserSession(db, first))
	want("ended", first, false)
	want("second", second, true)
	third := open(later)
	must(ChangePassword(db, PasswordChange{UserID: uid, NewHash: "y", KeepSession: third}))
	want("other session after a password change", second, false)
	want("kept session", third, true)
	// A login checked against the former password, or on a disabled account.
	refused := func(what, hash string) {
		t.Helper()
		if _, err := CreateUserSession(db, uid, hash, later); !errors.Is(err, ErrAccountChanged) {
			t.Fatalf("%s: err = %v, want ErrAccountChanged", what, err)
		}
	}
	refused("former password", "x")
	if _, err := CreateUserSession(db, uid, "y", later); err != nil {
		t.Fatalf("current password: %v", err)
	}
	must(SetUserActive(db, id, false))
	refused("disabled account", "y")
	must(SetUserActive(db, id, true))
	want("disabled then enabled", third, false)
	last := open(later)
	if _, err := db.Exec(`INSERT INTO password_history (user_id, password_hash, replaced_at) VALUES (?, 'old', ?)`, uid, NowValue(currentDriver())); err != nil {
		t.Fatal(err)
	}
	must(DeleteUser(db, id))
	want("deleted account", last, false)
	var left int
	if err := db.QueryRow(`SELECT COUNT(*) FROM password_history WHERE user_id = ?`, uid).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d previous passwords left after the deletion, %v", left, err)
	}
	refused("deleted account", "y")
}
