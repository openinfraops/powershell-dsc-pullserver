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
func connectWithRetry(dsn string, timeout time.Duration) (*sql.DB, error) {
	database, err := sql.Open("sqlserver", dsn)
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
