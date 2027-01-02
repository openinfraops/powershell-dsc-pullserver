package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// fileTestDB is a database opened as the server does, with several connections.
func fileTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := OpenDB(&config.DBConfig{Driver: "sqlite", Database: filepath.Join(t.TempDir(), "test.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func fileTestDBWithUser(t *testing.T) (*sql.DB, int64) {
	t.Helper()
	db := fileTestDB(t)
	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	return db, addTestUser(t, db)
}

func mssqlTestDBWithUser(t *testing.T) (*sql.DB, int64) {
	t.Helper()
	host, port, user, pass := mssqlTestConfig(t)
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })
	db := mssqlFreshTestDB(t, user, pass, host, port)
	return db, addTestUser(t, db)
}

func addTestUser(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	id, err := InsertReturningID(db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)`, "A", "B", "a@review.local", "h0", "admin", true)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPasswordHistoryRule(t *testing.T) { checkPasswordHistoryRule(t, fileTestDBWithUser) }

func TestMSSQL_PasswordHistoryRule(t *testing.T) { checkPasswordHistoryRule(t, mssqlTestDBWithUser) }

func checkPasswordHistoryRule(t *testing.T, setup func(*testing.T) (*sql.DB, int64)) {
	db, user := setup(t)
	t.Run("current rule", func(t *testing.T) { checkCurrentHistoryRule(t, db, user) })
	t.Run("turned off during changes", func(t *testing.T) { checkHistoryTurnedOffDuringChanges(t, db, user) })
}

// The number of hashes to keep is the one of the moment of the change, whatever the caller read before.
func checkCurrentHistoryRule(t *testing.T, db *sql.DB, user int64) {
	settings, err := ReadAuthenticationSettings(db)
	if err != nil {
		t.Fatal(err)
	}
	for i, history := range []int{5, 0} {
		settings.History = history
		if err := SaveAuthenticationSettings(db, settings); err != nil {
			t.Fatal(err)
		}
		if err := ChangePassword(db, PasswordChange{UserID: user, NewHash: fmt.Sprintf("h%d", i+1)}); err != nil {
			t.Fatal(err)
		}
		if n, want := countTableRows(t, db, "password_history"), min(history, 1); n != want {
			t.Errorf("history of %d: %d hashes, want %d", history, n, want)
		}
	}
}

// At the same moment, a rule turned off leaves no hash. The requests of the console read the same
// rows: none of them may fail.
func checkHistoryTurnedOffDuringChanges(t *testing.T, db *sql.DB, user int64) {
	settings, err := ReadAuthenticationSettings(db)
	if err != nil {
		t.Fatal(err)
	}
	for round := range 20 {
		settings.History = 5
		if err := SaveAuthenticationSettings(db, settings); err != nil {
			t.Fatal(err)
		}
		session, err := CreateUserSession(db, user, "", time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 10 {
					// The changes end the session: it can be gone.
					if _, err := GetSessionAccount(db, session); err != nil && !errors.Is(err, sql.ErrNoRows) {
						t.Error(err)
					}
				}
			})
		}
		for i := range 4 {
			wg.Go(func() {
				if err := ChangePassword(db, PasswordChange{UserID: user, NewHash: fmt.Sprintf("r%d-%d", round, i)}); err != nil {
					t.Error(err)
				}
			})
		}
		settings.History = 0
		if err := SaveAuthenticationSettings(db, settings); err != nil {
			t.Error(err)
		}
		wg.Wait()
		if n := countTableRows(t, db, "password_history"); n != 0 {
			t.Fatalf("round %d: %d hashes left", round, n)
		}
	}
}

// A script of `migrate --out` stopped after any COMMIT leaves a database that the server accepts.
func TestOut_InterruptedScript(t *testing.T) {
	ms, err := loadMigrations("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	for commits := 1; commits <= 3; commits++ {
		db := fileTestDB(t)
		if err := migrateSet(db, "sqlite", ms[:12]); err != nil {
			t.Fatal(err)
		}
		script, err := BuildMigrationScript(db, "sqlite")
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.SplitAfterN(script.Body, "\nCOMMIT;", commits+1)
		if _, err := db.Exec(strings.Join(parts[:commits], "")); err != nil {
			t.Fatal(err)
		}
		if err := Migrate(db, "sqlite"); err != nil {
			t.Errorf("stopped after COMMIT %d: %v", commits, err)
		}
	}
}
