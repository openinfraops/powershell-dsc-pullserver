package store

import (
	"database/sql"
	"errors"
	"sync"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

func TestLastAdmin(t *testing.T) { checkLastAdmin(t, openMigratedSQLite(t)) }

func TestMSSQL_LastAdmin(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	checkLastAdmin(t, mssqlFreshTestDB(t, user, pass, host, port))
}

// checkLastAdmin: whatever the way, one active administrator is left.
func checkLastAdmin(t *testing.T, db *sql.DB) {
	t.Helper()
	add := func(email, role string, active bool) string {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES ('F', 'L', ?, 'x', ?, ?)`, email, role, active); err != nil {
			t.Fatal(err)
		}
		var id string
		if err := db.QueryRow(`SELECT id FROM users WHERE email = ?`, email).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	if _, err := db.Exec(`DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	a := add("a@example.test", "admin", true)
	b := add("b@example.test", "admin", false)
	add("c@example.test", "Admin", true) // not a role the console knows
	u := add("u@example.test", "user", true)

	profile := func(role string, active bool) schema.User {
		return schema.User{FirstName: "New", LastName: "L", Email: "a@example.test", Role: role, IsActive: active}
	}
	for name, err := range map[string]error{
		"delete":  DeleteUser(db, a),
		"disable": SetUserActive(db, a, false),
		"role":    UpdateUser(db, a, profile("user", true)),
		"status":  UpdateUser(db, a, profile("admin", false)),
	} {
		if !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s: err = %v, want ErrLastAdmin", name, err)
		}
	}
	var first, role string
	var active bool
	if err := db.QueryRow(`SELECT first_name, role, is_active FROM users WHERE id = ?`, a).Scan(&first, &role, &active); err != nil || first != "F" || role != "admin" || !active {
		t.Fatalf("a refused change left a trace: %s %s %v %v", first, role, active, err)
	}

	// Everything else still works.
	for name, err := range map[string]error{
		"profile of the last admin": UpdateUser(db, a, profile("admin", true)),
		"disable a user":            SetUserActive(db, u, false),
		"delete a user":             DeleteUser(db, u),
		"enable another admin":      SetUserActive(db, b, true),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Two administrators who disable each other: one must be left.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, id := range []string{a, b} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = SetUserActive(db, id, false) }()
	}
	wg.Wait()
	var left int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE id IN (?, ?) AND is_active = 1`, a, b).Scan(&left); err != nil || left != 1 {
		t.Fatalf("%d administrators left, want 1 (%v, errors %v)", left, err, errs)
	}
}
