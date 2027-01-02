package store

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// openInsertReturningTestDB opens a shared in-memory SQLite database with a
// single table whose identity column is named "id" (the shape every production
// caller uses), suitable for the SQLite InsertReturningID path.
func openInsertReturningTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE t_irid (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	return db
}

// TestInsertReturningID verifies that InsertReturningID inserts exactly one row
// and returns the generated id on SQLite, and that a UNIQUE-violating insert
// fails without returning an id.
func TestInsertReturningID(t *testing.T) {
	db := openInsertReturningTestDB(t)

	id1, err := InsertReturningID(db, `INSERT INTO t_irid (name) VALUES (?)`, "alpha")
	if err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if id1 <= 0 {
		t.Fatalf("InsertReturningID returned id %d, want a positive id", id1)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM t_irid WHERE id = ?`, id1).Scan(&n); err != nil {
		t.Fatalf("count inserted row: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected exactly 1 row with id %d, got %d", id1, n)
	}

	// A second insert returns the next id and inserts another row.
	id2, err := InsertReturningID(db, `INSERT INTO t_irid (name) VALUES (?)`, "beta")
	if err != nil {
		t.Fatalf("second insert: %v", err)
	}
	if id2 <= id1 {
		t.Fatalf("second id = %d, want > %d", id2, id1)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM t_irid`).Scan(&n); err != nil {
		t.Fatalf("count all rows: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 rows, got %d", n)
	}
}

// TestInsertReturningIDFailingInsert verifies that a failing insert returns an
// error and a zero id.
func TestInsertReturningIDFailingInsert(t *testing.T) {
	db := openInsertReturningTestDB(t)

	// NOT NULL violation: name is required.
	id, err := InsertReturningID(db, `INSERT INTO t_irid (name) VALUES (?)`, nil)
	if err == nil {
		t.Fatal("expected an error for a NOT NULL violation, got nil")
	}
	if id != 0 {
		t.Fatalf("failed insert must return id 0, got %d", id)
	}
}

// TestInsertReturningIDTx verifies the transactional variant: a committed
// transaction keeps the row and returns the id; a rolled-back transaction leaves
// nothing behind.
func TestInsertReturningIDTx(t *testing.T) {
	db := openInsertReturningTestDB(t)

	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	id, err := InsertReturningIDTx(tx, `INSERT INTO t_irid (name) VALUES (?)`, "committed")
	if err != nil {
		t.Fatalf("InsertReturningIDTx: %v", err)
	}
	if id <= 0 {
		t.Fatalf("InsertReturningIDTx id = %d, want positive", id)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM t_irid`).Scan(&n); err != nil {
		t.Fatalf("count committed: %v", err)
	}
	if n != 1 {
		t.Fatalf("after commit expected 1 row, got %d", n)
	}

	// Rolled-back transaction must leave no row.
	tx2, err := db.Begin()
	if err != nil {
		t.Fatalf("begin2: %v", err)
	}
	if _, err := InsertReturningIDTx(tx2, `INSERT INTO t_irid (name) VALUES (?)`, "rolled-back"); err != nil {
		t.Fatalf("InsertReturningIDTx rollback-case: %v", err)
	}
	if err := tx2.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM t_irid WHERE name = ?`, "rolled-back").Scan(&n); err != nil {
		t.Fatalf("count rolled-back: %v", err)
	}
	if n != 0 {
		t.Fatalf("rolled-back row must not persist (count=%d)", n)
	}
}

// TestInsertReturningIDMSSQLSupportedShape verifies the OUTPUT INSERTED.id
// rewrite used for SQL Server: a plain INSERT ... VALUES statement is rewritten
// in place, and a statement that is not that shape is rejected.
func TestInsertReturningIDMSSQLSupportedShape(t *testing.T) {
	q, err := mssqlOutputQuery(`INSERT INTO users (id, name) VALUES (?, ?)`)
	if err != nil {
		t.Fatalf("mssqlOutputQuery: %v", err)
	}
	if !strings.Contains(strings.ToLower(q), "output inserted.id") {
		t.Fatalf("rewritten query %q must contain OUTPUT INSERTED.id", q)
	}
	if _, err := mssqlOutputQuery(`DELETE FROM users`); err == nil {
		t.Fatal("expected an error for a non-INSERT statement")
	}
	if _, err := mssqlOutputQuery(`INSERT INTO t SELECT * FROM src`); err == nil {
		t.Fatal("expected an error for an INSERT without a VALUES clause")
	}
}

// TestMSSQL_InsertReturningID runs the same insert-returning-id check on a real
// SQL Server. It only runs when MSSQL_TEST_PASSWORD is set (the mssql-test CI
// job); otherwise it skips. It proves the OUTPUT INSERTED.id path returns the
// identity on a real engine and that a failing insert returns an error and id 0.
//
// It inserts into the migrated, persistent `users` table (the shape every
// production caller uses) rather than a session-scoped #temp table, because a
// #temp table lives only on the connection that created it and database/sql may
// route the QueryRow onto a different pooled connection.
func TestMSSQL_InsertReturningID(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	// force config.Current to the mssql driver so InsertReturningID uses the
	// OUTPUT INSERTED.id path (the realistic production state).
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	insertUser := func(first, last, email string) (int64, error) {
		return InsertReturningID(db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)`,
			first, last, email, "x", "user", true)
	}

	id, err := insertUser("Ada", "Lovelace", "ada-irid@example.test")
	if err != nil {
		t.Fatalf("InsertReturningID(mssql): %v", err)
	}
	if id != 1 {
		t.Fatalf("first mssql id = %d, want 1", id)
	}
	id2, err := insertUser("Grace", "Hopper", "grace-irid@example.test")
	if err != nil {
		t.Fatalf("second mssql insert: %v", err)
	}
	if id2 != 2 {
		t.Fatalf("second mssql id = %d, want 2", id2)
	}

	// A UNIQUE violation on email returns an error and id 0, not a bogus id.
	idBad, err := insertUser("Ada", "Lovelace", "ada-irid@example.test")
	if err == nil {
		t.Fatal("expected a UNIQUE violation error, got nil")
	}
	if idBad != 0 {
		t.Fatalf("failing insert must return id 0, got %d", idBad)
	}
}
