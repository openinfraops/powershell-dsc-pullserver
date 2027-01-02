package store

import (
	"database/sql"
	"strings"
	"testing"
)

// A migration and its line in schema_migrations are written together. Otherwise, a server
// stopped between the two runs the migration again at the next start, and refuses to start.

func TestMigrationRecordedWithItsChanges(t *testing.T) {
	checkMigrationIsAtomic(t, openTestSQLite(t), "sqlite")
}

func TestMSSQL_MigrationRecordedWithItsChanges(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	checkMigrationIsAtomic(t, openMssqlTestDB(t, user, pass, host, port), "mssql")
}

func checkMigrationIsAtomic(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	const change = "CREATE TABLE atomic_test (id INT)"
	migration := func(sql string) []migrationSQL {
		return []migrationSQL{{Migration: Migration{Version: 1, Name: "atomic"}, SQLText: sql}}
	}
	// The migration takes its own number, so its line cannot be written.
	err := migrateSet(db, driver, migration(change+";\nINSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (1, 'taken', 'x', 'x');"))
	if err == nil || !strings.Contains(err.Error(), "record migration") {
		t.Fatalf("err = %v, want the line to be refused", err)
	}
	// Nothing is left: the next start can run the migration.
	if err := migrateSet(db, driver, migration(change)); err != nil {
		t.Errorf("next start: %v", err)
	}
	if err := migrateSet(db, driver, migration(change)); err != nil {
		t.Errorf("start after it: %v", err)
	}
}
