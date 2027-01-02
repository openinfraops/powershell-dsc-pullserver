package app

import (
	"database/sql"
	"path/filepath"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	_ "modernc.org/sqlite"
)

// setupMigratedDB creates a migrated temp-file SQLite database (the full
// production schema) and registers its close on teardown. A temp-file DB avoids
// the shared in-memory pool-drop issues seen with a :memory: DSN.
func setupMigratedDB(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := store.Migrate(db, "sqlite"); err != nil {
		db.Close()
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}
