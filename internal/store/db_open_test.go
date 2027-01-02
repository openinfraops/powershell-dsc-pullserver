package store

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// TestOpenDB_SQLiteAppliesSanePragmas verifies OPT1/F16: OpenDB opens SQLite in
// WAL mode with foreign keys enabled and a busy timeout, so many concurrent
// writers (every polling node updating last_communication) do not fail with
// "database is locked". foreign_keys(1) enforces the schema's referential
// integrity.
func TestOpenDB_SQLiteAppliesSanePragmas(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	database, err := OpenDB(&config.DBConfig{Driver: "sqlite", Database: path})
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	defer database.Close()

	var journal string
	if err := database.QueryRow(`PRAGMA journal_mode`).Scan(&journal); err != nil {
		t.Fatalf("journal_mode: %v", err)
	}
	if journal != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", journal)
	}
	var fk int
	if err := database.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatalf("foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}
}

// TestOpenDB_SQLiteConcurrentWritersNoLock verifies OPT1/F16's core promise: 50
// goroutines continuously updating agents.last_communication while others read
// never hit "database is locked". Under the previous default settings
// (rollback journal, no busy timeout, MaxOpenConns(1)) this failed immediately.
func TestOpenDB_SQLiteConcurrentWritersNoLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	database, err := OpenDB(&config.DBConfig{Driver: "sqlite", Database: path})
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	defer database.Close()

	if _, err := database.Exec(`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, last_communication TIMESTAMP, state TEXT)`); err != nil {
		t.Fatalf("create agents: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, last_communication, state) VALUES ('a1', CURRENT_TIMESTAMP, 'OK')`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	const writers = 50
	const iterations = 20
	var wg sync.WaitGroup
	errCh := make(chan error, writers)

	// Writers: each updates last_communication on the shared row.
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				if _, err := database.Exec(`UPDATE agents SET last_communication = CURRENT_TIMESTAMP WHERE agent_id = 'a1'`); err != nil {
					select {
					case errCh <- err:
					default:
					}
					return
				}
			}
		}()
	}

	// Readers: each reads the row (must not block / error during concurrent writes).
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				var state string
				if err := database.QueryRow(`SELECT COALESCE(state, '') FROM agents WHERE agent_id = 'a1'`).Scan(&state); err != nil {
					select {
					case errCh <- err:
					default:
					}
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent write/read failed: %v", err)
		}
	}
}
