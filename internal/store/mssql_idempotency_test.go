package store

// mssql_idempotency_test.go verifies, on a real SQL Server, that the migration
// runner is idempotent: running Migrate twice against the same database must be
// a no-op (no checksum drift, no duplicate-object error, no schema change).
// This is the operational contract the server relies on, because it calls
// Migrate at every start-up. It covers both the fresh 2.0.0 install path and the
// legacy (real v1.16.0 baseline) -> 2.0.0 upgrade path.
//
// It uses seedMSSQLLegacyDB (which applies the current 0001 baseline = the real
// v1.16.0 schema) to produce the legacy database, so the test is self-contained
// and reproducible: applying the baseline directly then running the runner
// exercises exactly the same upgrade code path a genuine v1.16.0 install goes
// through. (An ad-hoc database produced by the old pre-restructure SQL would
// carry stale schema_migrations checksums and therefore correctly refuse to be
// re-migrated, so it is not a clean legacy input here.)

import (
	"database/sql"
	"testing"
)

// migrateTwice runs Migrate twice on the same database and asserts the second
// run is a no-op: it neither errors nor changes the schema shape.
func migrateTwice(t *testing.T, db *sql.DB, label string) {
	t.Helper()
	if err := Migrate(db, "mssql"); err != nil {
		t.Fatalf("[%s] first Migrate: %v", label, err)
	}
	dump1 := mssqlSchemaDump(t, db)
	if err := Migrate(db, "mssql"); err != nil {
		t.Fatalf("[%s] second Migrate should be a no-op: %v", label, err)
	}
	dump2 := mssqlSchemaDump(t, db)
	if dump1 != dump2 {
		t.Fatalf("[%s] second migrate changed the schema", label)
	}
	t.Logf("[%s] double-migrate is a no-op (schema stable)", label)
}

func TestMSSQL_MigrateIdempotent_FreshAndLegacy(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)

	// Fresh 2.0.0 install.
	fresh := mssqlFreshTestDB(t, user, pass, host, port)
	migrateTwice(t, fresh, "fresh")

	// Legacy (real v1.16.0 baseline) -> 2.0.0 upgrade path.
	legacy := seedMSSQLLegacyDB(t, user, pass, host, port)
	migrateTwice(t, legacy, "legacy-v1.16.0")
}
