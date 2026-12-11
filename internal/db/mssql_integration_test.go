package db

// MSSQL integration test.
//
// This test ONLY runs when the environment variable MSSQL_TEST_PASSWORD is set;
// otherwise it skips instantly, so the normal unit-test CI (go test ./...) stays
// fast and needs no database. A dedicated GitHub Actions job (the `mssql-test`
// job in .github/workflows/release.yml) spins up a real SQL Server container on a hosted
// runner and sets these variables to prove the schema + migration on a real
// engine — the only thing a unit test of the statement strings cannot do.
//
// It validates the token_sha256 migration for BOTH cases:
//   - fresh database  : schema_mssql.sql then EnsureAPITokenSchema add the column
//     and the idx_user_api_tokens_sha256 index;
//   - pre-existing DB : a user_api_tokens table created BEFORE token_sha256 must
//     survive schema_mssql.sql (the original drift bug failed here with
//     "Invalid column name 'token_sha256'"), then migrate to column+index.
//
// Beyond the schema/migration DDL, the suite also executes the report
// write-path queries (drift_state UPDATE and error-group upsert) against the
// real engine. SQLite accepts "CASE WHEN <bool/BIT> THEN ... END" in a SET
// clause that SQL Server rejects with error 4145, so only a real engine can
// prove those UPDATEs are valid. These tests guard against a regression in
// either path (the drift last_flip UPDATE and the error-group "reappeared"
// UPDATE are both dialect-neutral now).

import (
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/microsoft/go-mssqldb"
)

// mssqlTestConfig is read from the environment. Missing password → test skips.
func mssqlTestConfig(t *testing.T) (host string, port int, user string, pass string) {
	t.Helper()
	host = envOr("MSSQL_TEST_HOST", "localhost")
	p := envOr("MSSQL_TEST_PORT", "1433")
	port = mustAtoi(t, p)
	user = envOr("MSSQL_TEST_USER", "sa")
	pass = os.Getenv("MSSQL_TEST_PASSWORD")
	if pass == "" {
		t.Skip("MSSQL_TEST_PASSWORD not set; skipping MSSQL integration test")
	}
	return host, port, user, pass
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		t.Fatalf("bad int %q: %v", s, err)
	}
	return n
}

// mssqlDSN builds a go-mssqldb connection string. For a CI container there is no
// TLS certificate, so encryption is disabled and the server cert is trusted.
func mssqlDSN(user, pass, host string, port int, dbName string) string {
	q := url.Values{}
	q.Set("database", dbName)
	q.Set("encrypt", "disable")
	q.Set("trustservercertificate", "true")
	u := &url.URL{
		Scheme:   "sqlserver",
		User:     url.UserPassword(user, pass),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: q.Encode(),
	}
	return u.String()
}

// connectWithRetry opens the pool and pings until the server answers, returning
// the first successful ping. This absorbs the SQL Server container warm-up after
// the port is exposed but before the engine accepts queries.
//
// It opens with the "mssql" driver name (not "sqlserver"). go-mssqldb registers
// two drivers: "mssql" performs query-token pre-processing (translating "?") and
// "sqlserver" is the preferred one that does NOT pre-process. The production app
// is configured with `database.driver = "mssql"` (see config_example.json /
// doc/Configuration.md) and every DB query in this codebase uses "?" placeholders,
// so the driver used here MUST be "mssql" for the "?" to be translated to @pN on a
// real engine; with "sqlserver" the queries fail with "Incorrect syntax near '?'".
func connectWithRetry(dsn string, timeout time.Duration) (*sql.DB, error) {
	database, err := sql.Open("mssql", dsn)
	if err != nil {
		return nil, err
	}
	database.SetMaxOpenConns(1)
	deadline := time.Now().Add(timeout)
	for {
		if err := database.Ping(); err == nil {
			return database, nil
		}
		if time.Now().After(deadline) {
			database.Close()
			return nil, fmt.Errorf("mssql not reachable within %s: %w", timeout, err)
		}
		time.Sleep(2 * time.Second)
	}
}

func mssqlSchemaPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// internal/db/mssql_integration_test.go -> repo root is two dirs up.
	return filepath.Join(filepath.Dir(file), "..", "..", "db", "schema_mssql.sql")
}

func columnCount(t *testing.T, database *sql.DB, col string) int {
	t.Helper()
	var n int
	// The column/table name is a constant from our own schema (never user
	// input), so it is interpolated directly: go-mssqldb does not accept a `?`
	// placeholder here.
	row := database.QueryRow(`SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'user_api_tokens' AND COLUMN_NAME = '` + col + `'`)
	if err := row.Scan(&n); err != nil {
		t.Fatalf("count column %s: %v", col, err)
	}
	return n
}

func indexCount(t *testing.T, database *sql.DB, name string) int {
	t.Helper()
	var n int
	row := database.QueryRow(`SELECT COUNT(*) FROM sys.indexes WHERE name = '` + name + `' AND object_id = OBJECT_ID('user_api_tokens')`)
	if err := row.Scan(&n); err != nil {
		t.Fatalf("count index %s: %v", name, err)
	}
	return n
}

func assertTokenSHA256Present(t *testing.T, database *sql.DB) {
	t.Helper()
	if got := columnCount(t, database, "token_sha256"); got != 1 {
		t.Fatalf("token_sha256 column: got %d, want 1", got)
	}
	if got := indexCount(t, database, "idx_user_api_tokens_sha256"); got != 1 {
		t.Fatalf("idx_user_api_tokens_sha256 index: got %d, want 1", got)
	}
}

func TestMSSQL_TokenSHA256SchemaFreshAndMigration(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)

	schema, err := os.ReadFile(mssqlSchemaPath(t))
	if err != nil {
		t.Fatalf("read schema_mssql.sql: %v", err)
	}

	master, err := connectWithRetry(mssqlDSN(user, pass, host, port, "master"), 90*time.Second)
	if err != nil {
		t.Fatalf("connect to master: %v", err)
	}
	defer master.Close()

	// Create two throwaway databases: one fresh, one "old" (no token_sha256).
	dbName := fmt.Sprintf("mssql_ci_%d", time.Now().UnixNano())
	oldName := dbName + "_old"
	for _, name := range []string{dbName, oldName} {
		if _, err := master.Exec(fmt.Sprintf("CREATE DATABASE [%s]", name)); err != nil {
			t.Fatalf("create database %s: %v", name, err)
		}
	}
	t.Cleanup(func() {
		for _, name := range []string{oldName, dbName} {
			// Terminate any lingering connection then drop.
			_, _ = master.Exec(fmt.Sprintf("ALTER DATABASE [%s] SET SINGLE_USER WITH ROLLBACK IMMEDIATE", name))
			_, _ = master.Exec(fmt.Sprintf("IF DB_ID(N'%s') IS NOT NULL DROP DATABASE [%s]", name, name))
		}
	})

	// 1. FRESH database: schema then EnsureAPITokenSchema add column+index.
	fresh, err := connectWithRetry(mssqlDSN(user, pass, host, port, dbName), 30*time.Second)
	if err != nil {
		t.Fatalf("connect to fresh db: %v", err)
	}
	defer fresh.Close()
	if _, err := fresh.Exec(string(schema)); err != nil {
		t.Fatalf("apply schema_mssql.sql (fresh): %v", err)
	}
	if err := EnsureAPITokenSchema(fresh, "mssql"); err != nil {
		t.Fatalf("EnsureAPITokenSchema (fresh): %v", err)
	}
	assertTokenSHA256Present(t, fresh)

	// 2. OLD database: user_api_tokens WITHOUT token_sha256 must survive the
	// schema file (this is the drift bug), then migrate to column+index.
	old, err := connectWithRetry(mssqlDSN(user, pass, host, port, oldName), 30*time.Second)
	if err != nil {
		t.Fatalf("connect to old db: %v", err)
	}
	defer old.Close()
	if _, err := old.Exec(`CREATE TABLE user_api_tokens (
		id INT IDENTITY(1,1) PRIMARY KEY,
		user_id INT NOT NULL,
		token_hash NVARCHAR(255) NOT NULL,
		label NVARCHAR(255),
		is_active BIT DEFAULT 1,
		created_at DATETIME DEFAULT GETUTCDATE(),
		revoked_at DATETIME)`); err != nil {
		t.Fatalf("create legacy user_api_tokens: %v", err)
	}

	// Schema must apply without error on the pre-existing table (regression:
	// previously it created the index on the absent column -> "Invalid column
	// name 'token_sha256'").
	if _, err := old.Exec(string(schema)); err != nil {
		t.Fatalf("apply schema_mssql.sql (old): %v", err)
	}
	if got := columnCount(t, old, "token_sha256"); got != 0 {
		t.Fatalf("token_sha256 column present before migration (got %d)", got)
	}

	if err := EnsureAPITokenSchema(old, "mssql"); err != nil {
		t.Fatalf("EnsureAPITokenSchema (old): %v", err)
	}
	assertTokenSHA256Present(t, old)
}

// mssqlFreshTestDB creates a throwaway database on the CI SQL Server instance,
// applies schema_mssql.sql, and registers cleanup to drop it afterwards. It is
// used by the report write-path tests, which need the real tables (drift_state,
// drift_events, error_groups, error_occurrences).
func mssqlFreshTestDB(t *testing.T, user, pass, host string, port int, schema []byte) *sql.DB {
	t.Helper()
	master, err := connectWithRetry(mssqlDSN(user, pass, host, port, "master"), 90*time.Second)
	if err != nil {
		t.Fatalf("connect to master: %v", err)
	}
	defer master.Close()
	name := fmt.Sprintf("mssql_ci_%d", time.Now().UnixNano())
	if _, err := master.Exec(fmt.Sprintf("CREATE DATABASE [%s]", name)); err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}
	t.Cleanup(func() {
		// Terminate any lingering connection then drop.
		_, _ = master.Exec(fmt.Sprintf("ALTER DATABASE [%s] SET SINGLE_USER WITH ROLLBACK IMMEDIATE", name))
		_, _ = master.Exec(fmt.Sprintf("IF DB_ID(N'%s') IS NOT NULL DROP DATABASE [%s]", name, name))
	})
	db, err := connectWithRetry(mssqlDSN(user, pass, host, port, name), 30*time.Second)
	if err != nil {
		t.Fatalf("connect to fresh db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(string(schema)); err != nil {
		t.Fatalf("apply schema_mssql.sql: %v", err)
	}
	return db
}

// TestMSSQL_DriftStateUpdate proves the drift_state UPDATE runs on a real SQL
// Server. SQLite accepts "last_flip=CASE WHEN ? THEN ? ELSE last_flip END" with
// a Go bool predicate, but T-SQL rejects it with error 4145 (an expression of
// non-boolean type ... near THEN), which rolled the whole report back while the
// handler still returned 200. This test fails before the fix that computes
// last_flip in Go.
func TestMSSQL_DriftStateUpdate(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	schema, err := os.ReadFile(mssqlSchemaPath(t))
	if err != nil {
		t.Fatalf("read schema_mssql.sql: %v", err)
	}
	db := mssqlFreshTestDB(t, user, pass, host, port, schema)

	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const agent, checksum, resID = "drift-agent", "AABBCCDD00112233", "R1"

	// 1. First report: resource in desired state -> INSERT drift_state.
	applyDrift(t, db, DriftInput{
		AgentID: agent, ReportID: 1,
		StatusData: []string{driftSD(checksum, resID, "Res1", true)},
		Now: base, Threshold: 2, Period: 24 * time.Hour,
	})
	// 2. Second report, same config, resource now NOT desired -> UPDATE with a
	// state change (this is where the "CASE WHEN ?" predicate ran and, on the
	// pre-fix code, raised 4145 on SQL Server).
	applyDrift(t, db, DriftInput{
		AgentID: agent, ReportID: 2,
		StatusData: []string{driftSD(checksum, resID, "Res1", false)},
		Now: base.Add(time.Minute), Threshold: 2, Period: 24 * time.Hour,
	})
	// 3. Third report, still NOT desired -> UPDATE with no state change (the
	// ELSE branch must also be valid on SQL Server).
	applyDrift(t, db, DriftInput{
		AgentID: agent, ReportID: 3,
		StatusData: []string{driftSD(checksum, resID, "Res1", false)},
		Now: base.Add(2 * time.Minute), Threshold: 2, Period: 24 * time.Hour,
	})
}

// TestMSSQL_ErrorGroupUpsertReappear proves the error-group upsert runs on a
// real SQL Server, including the "archived group reappears" UPDATE. SQLite
// accepts the old "CASE WHEN archived = 1 THEN ... END" in the SET clause, but
// T-SQL rejects it with error 4145 when archived is a BIT column. This test
// fails before the fix that split the reappear logic into two UPDATEs.
func TestMSSQL_ErrorGroupUpsertReappear(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	schema, err := os.ReadFile(mssqlSchemaPath(t))
	if err != nil {
		t.Fatalf("read schema_mssql.sql: %v", err)
	}
	db := mssqlFreshTestDB(t, user, pass, host, port, schema)

	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	msg := "Failed on n1 accessing C:\\data\\file.txt guid 12345678-1234-1234-1234-123456789012"

	// Insert the group, then re-report the same error -> exercises the base-field
	// UPDATE (and the COUNT + INSERT guards).
	for _, id := range []int64{1, 2} {
		applyErrorGroups(t, db, ErrorGroupWriteInput{
			AgentID: "n1", ReportID: id,
			Errors: []string{msg}, StatusData: []string{},
			Now: base.Add(time.Duration(id) * time.Minute), Rules: nil, DailyLimit: 1000,
		})
	}

	// Archive the group, then re-report: the "reappeared" UPDATE must run (it was
	// the "CASE WHEN archived = 1" that raised 4145 before the fix).
	var fp string
	if err := db.QueryRow(`SELECT fingerprint FROM error_groups`).Scan(&fp); err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if _, err := db.Exec(`UPDATE error_groups SET archived=1, status=? WHERE fingerprint=?`, ErrorGroupStatusResolved, fp); err != nil {
		t.Fatalf("archive group: %v", err)
	}
	applyErrorGroups(t, db, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 3,
		Errors: []string{msg}, StatusData: []string{},
		Now: base.Add(3 * time.Minute), Rules: nil, DailyLimit: 1000,
	})

	var archived bool
	if err := db.QueryRow(`SELECT archived FROM error_groups WHERE fingerprint=?`, fp).Scan(&archived); err != nil {
		t.Fatalf("read archived: %v", err)
	}
	if archived {
		t.Fatalf("group still archived after reappearing, want reopened")
	}
}
