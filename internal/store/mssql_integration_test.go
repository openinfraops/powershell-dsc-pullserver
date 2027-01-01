package store

// MSSQL integration test.
//
// This test ONLY runs when the environment variable MSSQL_TEST_PASSWORD is set;
// otherwise it skips instantly, so the normal unit-test CI (go test ./...) stays
// fast and needs no database. A dedicated GitHub Actions job (the `mssql-test`
// job in .github/workflows/release.yml) spins up a real SQL Server container on a hosted
// runner and sets these variables to prove the schema + migration on a real
// engine — the only thing a unit test of the statement strings cannot do.
//
// It validates the token_sha256 migration for BOTH cases via the migration
// runner (the single source of truth):
//   - fresh database  : Migrate builds the whole schema, including token_sha256
//     and the idx_user_api_tokens_sha256 index (folded from the old
//     EnsureAPITokenSchema);
//   - legacy database : a database that started as a pre-2.0 install (the
//     0001_initial baseline applied directly, schema_migrations empty) is
//     stamped at v1 by the compatibility step, then upgraded to v2, keeping the
//     token_sha256 column + index.
//
// Beyond the schema/migration DDL, the suite also executes the report
// write-path queries (drift_state UPDATE and error-group upsert) against the
// real engine. SQLite accepts "CASE WHEN <bool/BIT> THEN ... END" in a SET
// clause that SQL Server rejects with error 4145, so only a real engine can
// prove those UPDATEs are valid. These tests guard against a regression in
// either path (the drift last_flip UPDATE and the error-group "reappeared"
// UPDATE are both dialect-neutral now).

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/microsoft/go-mssqldb"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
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
// is configured with `database.driver = "mssql"` (see examples/config.json /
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
		pingErr := database.Ping()
		if pingErr == nil {
			return database, nil
		}
		if time.Now().After(deadline) {
			database.Close()
			// Use the actual Ping error (not the sql.Open error, which is nil here
			// and would be printed as "%!w(<nil>)"); the real reason a login/TCP
			// attempt failed (e.g. 18456) is what an operator needs to see.
			return nil, fmt.Errorf("mssql not reachable within %s: %w", timeout, pingErr)
		}
		time.Sleep(2 * time.Second)
	}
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

// agentIndexCount counts an index on the agents table (table name/object are a
// constant from our own schema, so it is interpolated).
func agentIndexCount(t *testing.T, database *sql.DB, name string) int {
	t.Helper()
	var n int
	row := database.QueryRow(`SELECT COUNT(*) FROM sys.indexes WHERE name = '` + name + `' AND object_id = OBJECT_ID('agents')`)
	if err := row.Scan(&n); err != nil {
		t.Fatalf("count index %s on agents: %v", name, err)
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

// openMssqlTestDB creates a throwaway database on the CI SQL Server instance and
// returns the connection (without applying any schema). Cleanup drops it.
func openMssqlTestDB(t *testing.T, user, pass, host string, port int) *sql.DB {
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
	return db
}

// mssqlFreshTestDB creates a throwaway database and applies the migration runner
// (the single source of truth) to produce the current production schema.
func mssqlFreshTestDB(t *testing.T, user, pass, host string, port int) *sql.DB {
	t.Helper()
	db := openMssqlTestDB(t, user, pass, host, port)
	if err := Migrate(db, "mssql"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return db
}

func TestMSSQL_TokenSHA256SchemaFreshAndMigration(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)

	// 1. FRESH database: the migration runner builds the full schema, including
	// token_sha256 and its unique index (folded from the old EnsureAPITokenSchema).
	fresh := mssqlFreshTestDB(t, user, pass, host, port)
	assertTokenSHA256Present(t, fresh)

	// 2. LEGACY database: a pre-2.0 install (the 0001_initial baseline applied
	// directly, schema_migrations empty) is stamped at v1 by the compatibility
	// step and then upgraded to v2, keeping token_sha256 + its index.
	legacy := openMssqlTestDB(t, user, pass, host, port)
	base, err := readMigrationSQL(Migration{Version: 1, Name: "initial"}, "mssql")
	if err != nil {
		t.Fatalf("read baseline: %v", err)
	}
	if _, err := legacy.Exec(string(base)); err != nil {
		t.Fatalf("apply baseline: %v", err)
	}
	if err := Migrate(legacy, "mssql"); err != nil {
		t.Fatalf("Migrate(legacy): %v", err)
	}
	assertTokenSHA256Present(t, legacy)
	var dbVersion string
	if err := legacy.QueryRow(`SELECT db_version FROM dsc_infra_info WHERE id = 1`).Scan(&dbVersion); err != nil {
		t.Fatalf("read db_version: %v", err)
	}
	if dbVersion != "2.0.3" {
		t.Fatalf("db_version = %q, want 2.0.3", dbVersion)
	}
}

// TestMSSQL_0001_0002MigrationsAndAgentIDUniqueIndex verifies, on a real SQL
// Server, that both migrations record in schema_migrations and that the
// case-insensitive unique index on agents(agent_id) is created — and that it
// refuses a duplicate that differs only by case (SQL Server's default collation
// is already case-insensitive).
func TestMSSQL_0001_0002MigrationsAndAgentIDUniqueIndex(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	// schema_migrations must record both 0001 and 0002.
	rows, err := db.Query(`SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatalf("read schema_migrations: %v", err)
	}
	defer rows.Close()
	var versions []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("scan version: %v", err)
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if len(versions) != 13 || versions[0] != 1 || versions[1] != 2 || versions[2] != 3 || versions[3] != 4 || versions[4] != 5 || versions[5] != 6 || versions[6] != 7 || versions[7] != 8 || versions[8] != 9 || versions[9] != 10 || versions[10] != 11 || versions[11] != 12 || versions[12] != 13 {
		t.Fatalf("schema_migrations versions = %v, want [1 2 3 4 5 6 7 8 9 10 11 12 13]", versions)
	}

	// The unique index must exist.
	if got := agentIndexCount(t, db, "idx_agents_agent_id_nocase"); got != 1 {
		t.Fatalf("idx_agents_agent_id_nocase index: got %d, want 1", got)
	}

	// Inserting two agent_id values differing only by case must be refused.
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('AGENT-A', 'node-a')`); err != nil {
		t.Fatalf("insert AGENT-A: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('agent-a', 'node-a2')`); err == nil {
		t.Fatalf("expected the case-insensitive unique index to refuse 'agent-a'")
	}
}

// TestMSSQL_GateProgressQuery proves the gate-progress per-member query
// (SELECT deleted_at, maintenance FROM agents WHERE agent_id = ?) is valid on a
// real SQL Server. It is the query that decides whether a ring member is active:
// if it were not dialect-valid, a deleted/in-maintenance node would be counted as
// healthy and a gate could open too early.
func TestMSSQL_GateProgressQuery(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	for _, stmt := range []string{
		`INSERT INTO agents (agent_id, node_name, maintenance) VALUES ('n1', 'node-1', 0)`,
		`INSERT INTO agents (agent_id, node_name, maintenance) VALUES ('n2', 'node-2', 1)`,
		`INSERT INTO agents (agent_id, node_name, deleted_at) VALUES ('n3', 'node-3', '2026-01-01T00:00:00')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
	}

	var deletedAt, maintenance interface{}
	if err := db.QueryRow(`SELECT deleted_at, maintenance FROM agents WHERE agent_id = ?`, "n1").Scan(&deletedAt, &maintenance); err != nil {
		t.Fatalf("gate-progress query (active): %v", err)
	}
	if err := db.QueryRow(`SELECT deleted_at, maintenance FROM agents WHERE agent_id = ?`, "n2").Scan(&deletedAt, &maintenance); err != nil {
		t.Fatalf("gate-progress query (maintenance): %v", err)
	}
	if err := db.QueryRow(`SELECT deleted_at, maintenance FROM agents WHERE agent_id = ?`, "n3").Scan(&deletedAt, &maintenance); err != nil {
		t.Fatalf("gate-progress query (deleted): %v", err)
	}
	if deletedAt == nil {
		t.Fatalf("expected deleted_at to be non-nil for the deleted agent")
	}
}

// TestMSSQL_DriftStateUpdate proves the drift_state UPDATE runs on a real SQL
// Server. SQLite accepts "last_flip=CASE WHEN ? THEN ? ELSE last_flip END" with
// a Go bool predicate, but T-SQL rejects it with error 4145 (an expression of
// non-boolean type ... near THEN), which rolled the whole report back while the
// handler still returned 200. This test fails before the fix that computes
// last_flip in Go.
func TestMSSQL_DriftStateUpdate(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const agent, checksum, resID = "drift-agent", "AABBCCDD00112233", "R1"

	// 1. First report: resource in desired state -> INSERT drift_state.
	applyDrift(t, db, DriftInput{
		AgentID: agent, ReportID: 1,
		StatusData: []string{driftSD(checksum, resID, "Res1", true)},
		Now:        base, Threshold: 2, Period: 24 * time.Hour,
	})
	// 2. Second report, same config, resource now NOT desired -> UPDATE with a
	// state change (this is where the "CASE WHEN ?" predicate ran and, on the
	// pre-fix code, raised 4145 on SQL Server).
	applyDrift(t, db, DriftInput{
		AgentID: agent, ReportID: 2,
		StatusData: []string{driftSD(checksum, resID, "Res1", false)},
		Now:        base.Add(time.Minute), Threshold: 2, Period: 24 * time.Hour,
	})
	// 3. Third report, still NOT desired -> UPDATE with no state change (the
	// ELSE branch must also be valid on SQL Server).
	applyDrift(t, db, DriftInput{
		AgentID: agent, ReportID: 3,
		StatusData: []string{driftSD(checksum, resID, "Res1", false)},
		Now:        base.Add(2 * time.Minute), Threshold: 2, Period: 24 * time.Hour,
	})
}

// TestMSSQL_ErrorGroupUpsertReappear proves the error-group upsert runs on a
// real SQL Server, including the "archived group reappears" UPDATE. SQLite
// accepts the old "CASE WHEN archived = 1 THEN ... END" in the SET clause, but
// T-SQL rejects it with error 4145 when archived is a BIT column. This test
// fails before the fix that split the reappear logic into two UPDATEs.
func TestMSSQL_ErrorGroupUpsertReappear(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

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

// mssqlSchemaDump returns a canonical, sorted textual dump of a SQL Server
// database's structure: tables, their columns (name, type, nullability), and the
// named indexes with their uniqueness/primary-key flags. Like the SQLite dump it
// compares SHAPE only, so it is the right tool for the F32 schema-equality
// assertion.
func mssqlSchemaDump(t *testing.T, db *sql.DB) string {
	t.Helper()
	var b strings.Builder

	tables, err := db.Query(`SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE='BASE TABLE' ORDER BY TABLE_NAME`)
	if err != nil {
		t.Fatalf("mssql dump: list tables: %v", err)
	}
	var names []string
	for tables.Next() {
		var tbl string
		if err := tables.Scan(&tbl); err != nil {
			tables.Close()
			t.Fatalf("mssql dump: scan table: %v", err)
		}
		names = append(names, tbl)
	}
	if err := tables.Err(); err != nil {
		tables.Close()
		t.Fatalf("mssql dump: tables iter: %v", err)
	}
	tables.Close()

	// Query columns only after the TABLES cursor is fully drained and closed: a
	// MaxOpenConns(1) pool cannot hold two open result sets at once, so nesting a
	// COLUMNS query inside the TABLES iteration deadlocks on a real engine.
	for _, tbl := range names {
		cols, err := db.Query(`SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME=? ORDER BY ORDINAL_POSITION`, tbl)
		if err != nil {
			t.Fatalf("mssql dump: columns of %s: %v", tbl, err)
		}
		fmt.Fprintf(&b, "TABLE %s\n", tbl)
		for cols.Next() {
			var name, dtype, nullable string
			if err := cols.Scan(&name, &dtype, &nullable); err != nil {
				cols.Close()
				t.Fatalf("mssql dump: scan column %s: %v", tbl, err)
			}
			fmt.Fprintf(&b, "  col %s:%s nullable=%s\n", name, dtype, nullable)
		}
		if err := cols.Err(); err != nil {
			cols.Close()
			t.Fatalf("mssql dump: columns iter %s: %v", tbl, err)
		}
		cols.Close()
	}

	// Scope the index dump to the application tables (the same set the table
	// query returns via INFORMATION_SCHEMA.TABLES). sys.indexes includes indexes
	// on SQL Server's internal system tables (syscommittab, db_ledger*, sys*,
	// Service Broker queue_messages*, etc.) that are NOT part of the application
	// schema and whose names can differ per engine/database, which would make the
	// fresh-vs-upgraded comparison spuriously differ.
	idxs, err := db.Query(`SELECT i.name, OBJECT_NAME(i.object_id), i.is_unique, i.is_primary_key
		FROM sys.indexes i
		WHERE i.name IS NOT NULL
		  AND OBJECT_SCHEMA_NAME(i.object_id) = 'dbo'
		  AND i.object_id IN (SELECT OBJECT_ID(TABLE_SCHEMA + '.' + TABLE_NAME) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE = 'BASE TABLE')
		ORDER BY i.name`)
	if err != nil {
		t.Fatalf("mssql dump: list indexes: %v", err)
	}
	type idxRow struct {
		name   string
		tbl    string
		unique bool
		pk     bool
	}
	var rows []idxRow
	for idxs.Next() {
		var name, tbl string
		var unique, pk bool
		if err := idxs.Scan(&name, &tbl, &unique, &pk); err != nil {
			idxs.Close()
			t.Fatalf("mssql dump: scan index: %v", err)
		}
		// Auto-generated PRIMARY KEY / UNIQUE constraint index names look like
		// PK__<table8>__<hex> or UQ__<table8>__<hex>; the hex suffix is a random
		// per-database value, so it must be stripped for a stable fresh-vs-upgraded
		// comparison. Explicitly named indexes (idx_*, uq_*, ux_*, pk_*, fk_*,
		// plus the app's pk_ring_deployment_members) are left unchanged.
		rows = append(rows, idxRow{name: normalizeAutoIndexName(name), tbl: tbl, unique: unique, pk: pk})
	}
	if err := idxs.Err(); err != nil {
		idxs.Close()
		t.Fatalf("mssql dump: indexes iter: %v", err)
	}
	idxs.Close()

	// Sort by (normalised name, table): the normalised form collapses the random
	// per-database hex suffix, so two tables whose verb-prefix collides (e.g.
	// configuration_model and configuration_repo_settings both -> PK__configur__auto)
	// would otherwise be printed in an order that depends on the random hex. Sorting
	// in Go by (name, table) makes the dump deterministic across databases.
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].name != rows[j].name {
			return rows[i].name < rows[j].name
		}
		return rows[i].tbl < rows[j].tbl
	})
	for _, r := range rows {
		fmt.Fprintf(&b, "INDEX %s on %s unique=%v pk=%v\n", r.name, r.tbl, r.unique, r.pk)
	}

	return b.String()
}

// normalizeAutoIndexName strips the random hex suffix from SQL Server's
// auto-generated constraint index names so a schema comparison is stable across
// databases. An inline "PRIMARY KEY" / "UNIQUE" in CREATE TABLE yields an index
// named PK__<table8>__<hex> / UQ__<table8>__<hex> whose <hex> is generated per
// database; otherwise all databases would differ spuriously. Explicitly named
// indexes (idx_*, uq_*, ux_*, pk_*, fk_*) are returned unchanged.
func normalizeAutoIndexName(name string) string {
	if strings.HasPrefix(name, "PK__") || strings.HasPrefix(name, "UQ__") {
		if i := strings.LastIndex(name, "__"); i > 0 {
			return name[:i] + "__auto"
		}
	}
	return name
}

// seedMSSQLLegacyDB applies the 0001 baseline (a pre-2.0 database, no
// schema_migrations bookkeeping) and seeds representative data, so the runner's
// compatibility step upgrades it exactly like a real pre-2.0 install.
func seedMSSQLLegacyDB(t *testing.T, user, pass, host string, port int) *sql.DB {
	t.Helper()
	db := openMssqlTestDB(t, user, pass, host, port)
	base, err := readMigrationSQL(Migration{Version: 1, Name: "initial"}, "mssql")
	if err != nil {
		t.Fatalf("read baseline: %v", err)
	}
	if _, err := db.Exec(string(base)); err != nil {
		t.Fatalf("apply baseline: %v", err)
	}
	// Mixed-case agent_id -> must be canonicalised by the 0002 preflight.
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('AbC-123', 'node-1')`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	// Child rows: they must follow the agent, foreign keys being always enforced.
	for _, stmt := range []string{
		`INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('AbC-123', 'env', 'prod')`,
		`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('AbC-123', 'base')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("seed child row: %v", err)
		}
	}
	// Mutable (email) SAML NameID -> sets saml_allow_mutable_nameid to 1.
	if _, err := db.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format)
		VALUES ('A', 'B', 'a@example.test', 'x', 'user', 'saml', 'https://idp', 'bound-1', 'urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress')`); err != nil {
		t.Fatalf("seed saml user: %v", err)
	}
	return db
}

// seedMSSQLLegacyDBCanonical is the same v1.16.0 database as seedMSSQLLegacyDB
// but with a canonical (already lower-case) agent_id, so `migrate --out` is
// willing to generate a script for it. It is the fixture for the out-vs-normal
// equality test.
func seedMSSQLLegacyDBCanonical(t *testing.T, user, pass, host string, port int) *sql.DB {
	t.Helper()
	db := openMssqlTestDB(t, user, pass, host, port)
	base, err := readMigrationSQL(Migration{Version: 1, Name: "initial"}, "mssql")
	if err != nil {
		t.Fatalf("read baseline: %v", err)
	}
	if _, err := db.Exec(string(base)); err != nil {
		t.Fatalf("apply baseline: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('abc-123', 'node-1')`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format)
		VALUES ('A', 'B', 'a@example.test', 'x', 'user', 'saml', 'https://idp', 'bound-1', 'urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress')`); err != nil {
		t.Fatalf("seed saml user: %v", err)
	}
	return db
}

// TestMSSQL_MigrateOutMatchesNormal is the T3.C (1) assertion on a real SQL
// Server: a legacy database on which a generated `migrate --out` script is played
// (via the same GO-splitting the runner uses, which is what sqlcmd does) must end
// up with the same schema and the same schema_migrations bookkeeping as a normal
// Migrate.
func TestMSSQL_MigrateOutMatchesNormal(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)

	normal := seedMSSQLLegacyDBCanonical(t, user, pass, host, port)
	if err := Migrate(normal, "mssql"); err != nil {
		t.Fatalf("Migrate(normal): %v", err)
	}

	scripted := seedMSSQLLegacyDBCanonical(t, user, pass, host, port)
	script, err := BuildMigrationScript(scripted, "mssql")
	if err != nil {
		t.Fatalf("BuildMigrationScript: %v", err)
	}
	// A legacy DB is stamped at the baseline (v1) and has v2 (2.0.0), v3
	// (rc3), v4 (rc4), v5 (rc5) and v6 to v10 (2.0.1) and v11, v12 (2.0.2) and v13 (2.0.3) pending.
	if len(script.Migrations) != 12 || script.Migrations[0].Version != 2 || script.Migrations[1].Version != 3 || script.Migrations[2].Version != 4 || script.Migrations[3].Version != 5 || script.Migrations[4].Version != 6 || script.Migrations[5].Version != 7 || script.Migrations[6].Version != 8 || script.Migrations[7].Version != 9 || script.Migrations[8].Version != 10 || script.Migrations[9].Version != 11 || script.Migrations[10].Version != 12 || script.Migrations[11].Version != 13 {
		t.Fatalf("expected migrations 0002 to 0013 to be pending for a legacy DB, got %+v", script.Migrations)
	}
	// The migration's own SQL relies on a single transaction spanning its GO
	// batches (an ALTER in an earlier batch is visible to an UPDATE in a later
	// batch). That is exactly what the runner's execMigration provides — and what
	// a DBA gets by running the generated script's BEGIN/COMMIT under one sqlcmd
	// session — so apply the script the way the runner would.
	// sqlcmd starts its session with QUOTED_IDENTIFIER off: the script must turn it on.
	const turnOn = "SET QUOTED_IDENTIFIER ON;\nGO\n"
	refused := execMigration(scripted, "mssql", "SET QUOTED_IDENTIFIER OFF;\nGO\n"+strings.Replace(script.Body, turnOn, "", 1))
	if refused == nil || !strings.Contains(refused.Error(), "QUOTED_IDENTIFIER") {
		t.Fatalf("without %q: %v, want a refusal of SQL Server", turnOn, refused)
	}
	if err := execMigration(scripted, "mssql", "SET QUOTED_IDENTIFIER OFF;\nGO\n"+script.Body); err != nil {
		t.Fatalf("play generated script: %v", err)
	}

	if got, want := mssqlSchemaDump(t, scripted), mssqlSchemaDump(t, normal); got != want {
		t.Fatalf("scripted schema differs from a normal migrate\n--- scripted ---\n%s\n--- normal ---\n%s", got, want)
	}

	got := appliedChecksums(t, scripted)
	want := appliedChecksums(t, normal)
	if len(got) != len(want) {
		t.Fatalf("bookkeeping size differs: scripted %v, normal %v", got, want)
	}
	for v, c := range want {
		if got[v] != c {
			t.Fatalf("bookkeeping[%d] differs: scripted %q, normal %q", v, got[v], c)
		}
	}
}

// real SQL Server: a database upgraded from the pre-2.0 baseline must end up with
// the exact same table/column/index shape as a fresh 2.0.0 install. It also
// re-checks the safe-upgrade defaults, the agent_id canonicalisation and the
// db_version stamp on the upgraded database.
func TestMSSQL_UpgradeSchemaEqualsFresh(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)

	fresh := mssqlFreshTestDB(t, user, pass, host, port)
	upgraded := seedMSSQLLegacyDB(t, user, pass, host, port)
	if err := Migrate(upgraded, "mssql"); err != nil {
		t.Fatalf("Migrate(upgrade): %v", err)
	}

	if got, want := mssqlSchemaDump(t, fresh), mssqlSchemaDump(t, upgraded); got != want {
		t.Fatalf("upgraded schema differs from a fresh 2.0.0 install\n--- fresh ---\n%s\n--- upgraded ---\n%s", got, want)
	}

	// Safe-upgrade defaults + canonicalisation on the upgraded database.
	var id string
	if err := upgraded.QueryRow(`SELECT agent_id FROM agents`).Scan(&id); err != nil {
		t.Fatalf("read canonical agent_id: %v", err)
	}
	if id != "abc-123" {
		t.Fatalf("agent_id = %q, want 'abc-123'", id)
	}
	var quarantine bool
	if err := upgraded.QueryRow(`SELECT quarantine_enabled FROM dsc_settings WHERE id = 1`).Scan(&quarantine); err != nil {
		t.Fatalf("read quarantine_enabled: %v", err)
	}
	if quarantine {
		t.Fatalf("quarantine_enabled = true, want 0/false (upgrade)")
	}
	var dbVersion string
	if err := upgraded.QueryRow(`SELECT db_version FROM dsc_infra_info WHERE id = 1`).Scan(&dbVersion); err != nil {
		t.Fatalf("read db_version: %v", err)
	}
	if dbVersion != "2.0.3" {
		t.Fatalf("db_version = %q, want 2.0.3", dbVersion)
	}
}

// TestMSSQL_SchedulerHistoryTimestamps proves the scheduler task/run lifecycle
// functions persist their timestamp columns on a real SQL Server. The DATETIME
// columns (scheduler_tasks.next_run_at/last_run_at/updated_at and
// scheduler_task_runs.started_at/finished_at/created_at) must receive a
// time.Time bound natively by go-mssqldb; binding a "2006-01-02 15:04:05" string
// makes SQL Server implicitly convert nvarchar->datetime using the session
// DATEFORMAT, which fails with error 242 ("out of range") under a dmy/mdy
// language. This test fails on before the fix that binds time.Time for MSSQL.
func TestMSSQL_SchedulerHistoryTimestamps(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)
	const task = "test_rollout_monitor"

	next := time.Now().UTC().Add(5 * time.Minute)
	if err := UpsertSchedulerTask(db, "mssql", task, "Test rollout monitor", &next); err != nil {
		t.Fatalf("UpsertSchedulerTask: %v", err)
	}
	started := time.Now().UTC()
	if err := BeginSchedulerTaskRun(db, "mssql", task, "Test rollout monitor", "automatic", started, &next); err != nil {
		t.Fatalf("BeginSchedulerTaskRun: %v", err)
	}
	finished := time.Now().UTC()
	if err := CompleteSchedulerTaskRun(db, "mssql", task, "success", "done", finished, &next); err != nil {
		t.Fatalf("CompleteSchedulerTaskRun: %v", err)
	}

	// The run row must be persisted with a real timestamp.
	var startedAt, createdAt interface{}
	if err := db.QueryRow(`SELECT started_at, created_at FROM scheduler_task_runs WHERE task_name = ?`, task).Scan(&startedAt, &createdAt); err != nil {
		t.Fatalf("read scheduler_task_runs: %v", err)
	}
	if startedAt == nil {
		t.Fatalf("scheduler_task_runs.started_at is NULL; the write did not persist a datetime")
	}
	if createdAt == nil {
		t.Fatalf("scheduler_task_runs.created_at is NULL; the write did not persist a datetime")
	}
}

// assertDBTime reads a single timestamp column and asserts it round-trips to the
// exact instant `want` (UTC). It is the shared assertion for the formatDBTime
// write paths: the value must not be rejected nor silently re-interpreted.
func assertDBTime(t *testing.T, db *sql.DB, query string, want time.Time) {
	t.Helper()
	var raw interface{}
	if err := db.QueryRow(query).Scan(&raw); err != nil {
		t.Fatalf("%s: read: %v", query, err)
	}
	got, ok := parseDBTime(raw)
	if !ok {
		t.Fatalf("%s: unparseable datetime %v (%T)", query, raw, raw)
	}
	if !got.Equal(want) {
		t.Fatalf("%s = %s, want %s", query, got, want)
	}
}

// TestMSSQL_DateTimeBinding is the shared-root-cause regression test for the
// formatDBTime write path on a real SQL Server. The scheduler fix established
// that DATETIME columns must receive a time.Time bound natively by go-mssqldb
// rather than a "2006-01-02 15:04:05" string, which SQL Server implicitly
// converts nvarchar->datetime using the session DATEFORMAT: under a dmy/mdy
// language it silently swaps the day and month when both are <= 12 (e.g.
// "2026-12-01" -> Jan 12) and fails with error 242 ("out of range") when the
// day-of-month is > 12 (e.g. Dec 20 — the current date when this test was
// written).
//
// The same defect was in formatDBTime, which is used by the error-group
// (ApplyErrorGroupsTx), security-notification (InsertOrBumpSecurityNotification),
// drift (ApplyDriftTx) and reboot (ApplyRebootReportState) write paths. This test
// forces config.Current to the mssql driver (the realistic production state — the
// app sets it at start-up; the store's isMSSQL() reads it, so formatDBTime and the
// TOP/n vs LIMIT/n dialect branches all take their MSSQL path) and drives every
// one of those write paths with a base time whose day-of-month is 20. Before the
// formatDBTime fix each write failed with 242 (or, for a <=12 day, silently stored
// the wrong date); after it each persists the exact base instant.
func TestMSSQL_DateTimeBinding(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	// The store's driver-conditional helpers read config.Current (isMSSQL()).
	// There is no t.Parallel() in the store tests, so mutating this package-level
	// variable is safe; restore it so sibling tests keep the SQLite string path.
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	// Dec 20: a day-of-month > 12, the case that fails with 242 (and, for the
	// last run of this suite, is today's date) when a DATEFORMAT-dependent string
	// is bound.
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	// 1. error_groups: ApplyErrorGroupsTx persists first_seen/last_seen (+ the
	// seeded agent's registered_at) through formatDBTime.
	msg := "Failed on n1 accessing C:\\data\\file.txt guid 12345678-1234-1234-1234-123456789012"
	seedErrAgent(t, db, "n1", base.Add(-time.Hour))
	assertDBTime(t, db, `SELECT registered_at FROM agents WHERE agent_id = 'n1'`, base.Add(-time.Hour))
	applyErrorGroups(t, db, ErrorGroupWriteInput{
		AgentID: "n1", ReportID: 1,
		Errors: []string{msg}, StatusData: []string{},
		Now: base, Rules: nil, DailyLimit: 1000,
	})
	assertDBTime(t, db, `SELECT first_seen FROM error_groups`, base)

	// 2. security_notifications: InsertOrBumpSecurityNotification persists
	// first_seen/last_seen through formatDBTime.
	if err := InsertOrBumpSecurityNotification(db, "mssql", "agent.overwrite", "agent", "node:a1", "high", "overwrite a1", base); err != nil {
		t.Fatalf("InsertOrBumpSecurityNotification: %v", err)
	}
	assertDBTime(t, db, `SELECT first_seen FROM security_notifications`, base)

	// 3. drift: ApplyDriftTx persists drift_state.first_seen/last_seen through
	// formatDBTime.
	seedDriftAgent(t, db, "d1", "NODE-D1")
	applyDrift(t, db, DriftInput{
		AgentID: "d1", ReportID: 1,
		StatusData: []string{driftSD("AABBCCDD00112233", "R1", "Res1", false)},
		Now:        base, Threshold: 2, Period: 24 * time.Hour,
	})
	assertDBTime(t, db, `SELECT first_seen FROM drift_state WHERE agent_id = 'd1'`, base)

	// 4. reboot: ApplyRebootReportState freezes agents.reboot_pending_since at
	// `now` through formatDBTime.
	seedAgent(t, db, "a1")
	applyReboot(t, db, "a1", true, "admin", base, 3, 60)
	assertDBTime(t, db, `SELECT reboot_pending_since FROM agents WHERE agent_id = 'a1'`, base)
}

// TestMSSQL_RolloutGate drives the progressive-rollout gate write path against a
// real SQL Server. Before the dialect fix, each of these statements used
// SQLite-only "ON CONFLICT ... DO UPDATE" (error 156) and/or referenced the
// reserved [percent] column un-bracketed (error 156), so SaveRolloutPolicy,
// setGroupGateState, ForceGroupGateOpen, FreezeGroupGate and UnfreezeGroupGate
// all failed on SQL Server — no gate action worked at all. It also round-trips
// forced_at through GetGroupGate's COALESCE(forced_at, ”) back into
// setGroupGateState, which must rebind a time.Time (not the raw string) into the
// forced_at DATETIME column or it fails with 242.
func TestMSSQL_RolloutGate(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	// The store's driver-conditional helpers read config.Current (isMSSQL()); no
	// t.Parallel() in the store tests, so mutating the package variable is safe.
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	// Seed a deployment group. deployment_groups.id is IDENTITY on SQL Server, so
	// an explicit id cannot be inserted; read the generated value back by name.
	if _, err := db.Exec(`INSERT INTO deployment_groups (name, description, position) VALUES ('rollout-ring', '', 1)`); err != nil {
		t.Fatalf("seed deployment_group: %v", err)
	}
	var gid int64
	if err := db.QueryRow(`SELECT id FROM deployment_groups WHERE name = 'rollout-ring'`).Scan(&gid); err != nil {
		t.Fatalf("read deployment_group id: %v", err)
	}

	// Seed an agent + config to exercise the LIMIT 1 / TOP 1 read in
	// AgentConfigName on SQL Server (T-SQL has no LIMIT keyword).
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('n-conf', 'node-conf')`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('n-conf', 'cfg-1')`); err != nil {
		t.Fatalf("seed agent_configuration: %v", err)
	}
	if got := AgentConfigName(db, "n-conf"); got != "cfg-1" {
		t.Fatalf("AgentConfigName = %q, want %q", got, "cfg-1")
	}
	// An unknown agent has no config and no node name: must return "" without a
	// LIMIT syntax error on SQL Server.
	if got := AgentConfigName(db, "unknown-agent"); got != "" {
		t.Fatalf("AgentConfigName(unknown) = %q, want \"\"", got)
	}

	// 1. SaveRolloutPolicy (MERGE upsert).
	if err := SaveRolloutPolicy(db, "mssql", RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 50, FailureTolerancePct: 10, ObservationMinutes: 30}); err != nil {
		t.Fatalf("SaveRolloutPolicy: %v", err)
	}

	// 1b. Read the policy back. gate_enabled is a BIT column on SQL Server, which
	// the go-mssqldb driver scans as a Go bool; GetRolloutPolicy must scan it into
	// a bool (not an int) or it fails with "converting driver.Value type bool to a
	// int". This is the exact regression the fix guards against.
	p, err := GetRolloutPolicy(db, gid)
	if err != nil {
		t.Fatalf("GetRolloutPolicy: %v", err)
	}
	if !p.GateEnabled {
		t.Fatalf("GateEnabled = false, want true (gate_enabled BIT scan failed)")
	}
	if p.PromotionPercent != 50 || p.ObservationMinutes != 30 {
		t.Fatalf("policy = %+v, want PromotionPercent=50 ObservationMinutes=30", p)
	}

	// 2. ForceGroupGateOpen (MERGE upsert + RecordGateEvent with [percent]).
	if err := ForceGroupGateOpen(db, "mssql", gid, "admin@example.com", "expedite ring"); err != nil {
		t.Fatalf("ForceGroupGateOpen: %v", err)
	}

	// 3. Read the gate back and write it through setGroupGateState (the seed
	// helper of the tests): the string forced_at must be
	// rebound as a time.Time into the forced_at DATETIME column.
	g, err := GetGroupGate(db, gid)
	if err != nil {
		t.Fatalf("GetGroupGate: %v", err)
	}
	if g.State != GateStateForcedOpen {
		t.Fatalf("forced gate state = %q, want %q", g.State, GateStateForcedOpen)
	}
	if g.ForcedAt == "" {
		t.Fatalf("forced_at was not persisted: %+v", g)
	}
	if err := setGroupGateState(db, "mssql", g); err != nil {
		t.Fatalf("setGroupGateState (forced_at round-trip): %v", err)
	}

	// 4. A gate that was never forced has an empty forced_at; the monitor writes it
	// back through setGroupGateState too, which must bind "" as NULL (not 242).
	if err := setGroupGateState(db, "mssql", GroupGate{GroupID: gid, State: GateStateOpen, Percent: 100}); err != nil {
		t.Fatalf("setGroupGateState (empty forced_at): %v", err)
	}

	// 5. Freeze / Unfreeze (MERGE upserts).
	if err := FreezeGroupGate(db, "mssql", gid, "admin@example.com", "rollback"); err != nil {
		t.Fatalf("FreezeGroupGate: %v", err)
	}
	if err := UnfreezeGroupGate(db, "mssql", gid, "admin@example.com", "resume"); err != nil {
		t.Fatalf("UnfreezeGroupGate: %v", err)
	}

	// 6. Unfreeze must leave the gate open (the force/freeze are cleared).
	g, err = GetGroupGate(db, gid)
	if err != nil {
		t.Fatalf("GetGroupGate (final): %v", err)
	}
	if g.State != GateStateOpen {
		t.Fatalf("final gate state = %q, want %q", g.State, GateStateOpen)
	}

	// 7. ListGroupGateEvents reads the history with a row limit; on SQL Server
	// that is OFFSET/FETCH, not LIMIT. The unfreeze is followed by the opening
	// it leads to.
	events, err := ListGroupGateEvents(db, gid, 10)
	if err != nil {
		t.Fatalf("ListGroupGateEvents: %v", err)
	}
	if len(events) < 2 || events[0].Action != GateEventOpen || events[1].Action != GateEventUnfreeze {
		t.Fatalf("gate events (newest first) = %+v, want %q then %q", events, GateEventOpen, GateEventUnfreeze)
	}
}

// TestMSSQL_NonEnrolledExcludedFromProgress verifies the item-5 "enrolled"
// predicate (LOWER(COALESCE(state,”)) NOT IN ('waiting_for_registration',
// 'pending_enroll')) is valid on a real SQL Server and that a pre-enrolled member
// is excluded from the ring denominator and surfaced via NotEnrolled instead.
func TestMSSQL_NonEnrolledExcludedFromProgress(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	if _, err := db.Exec(`INSERT INTO deployment_groups (name, description, position) VALUES ('ring-A', '', 1)`); err != nil {
		t.Fatalf("seed deployment_group: %v", err)
	}
	var gid int64
	if err := db.QueryRow(`SELECT id FROM deployment_groups WHERE name = 'ring-A'`).Scan(&gid); err != nil {
		t.Fatalf("read group id: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('cfg', 'admin', ?)`, []byte("mof-content")); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	for _, a := range []struct{ id, node, state string }{
		{"a1", "NODE-A1", "Success"},
		{"a2", "NODE-A2", "Success"},
		{"p1", "PEN-P1", "waiting_for_registration"},
	} {
		if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state, effective_group_id) VALUES (?, ?, ?, ?)`, a.id, a.node, a.state, gid); err != nil {
			t.Fatalf("seed agent %s: %v", a.id, err)
		}
		if _, err := db.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'cfg')`, a.id); err != nil {
			t.Fatalf("seed agent config %s: %v", a.id, err)
		}
	}

	p, err := computeGroupProgressAggregated(db, gid)
	if err != nil {
		t.Fatalf("computeGroupProgressAggregated: %v", err)
	}
	if p.Total != 2 || p.NotEnrolled != 1 {
		t.Fatalf("expected total=2 notEnrolled=1, got %+v", p)
	}
	for _, m := range p.Missing {
		if m == "PEN-P1" {
			t.Fatalf("pre-enrolled node must not be in Missing on MSSQL, got %v", p.Missing)
		}
	}
}

// TestMSSQL_RolloutGatePersistsCounters proves the item-4 fix on a real SQL
// Server: ensureGroupGateRefreshed persists AppliedMembers / ValidatedMembers /
// TotalMembers from the same live progress the ring list uses, so a detail page
// reading the materialized group_gate row never shows 0/0/0 while the list shows
// e.g. 3/6. It exercises the MERGE-style setGroupGateState write with several
// agents (state + applied_config_checksum as NVARCHAR, effective_group_id as INT).
func TestMSSQL_RolloutGatePersistsCounters(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	// deployment_groups.id is IDENTITY on SQL Server, so read the id back by name.
	if _, err := db.Exec(`INSERT INTO deployment_groups (name, description, position) VALUES ('counters-ring', '', 1)`); err != nil {
		t.Fatalf("seed deployment_group: %v", err)
	}
	var gid int64
	if err := db.QueryRow(`SELECT id FROM deployment_groups WHERE name = 'counters-ring'`).Scan(&gid); err != nil {
		t.Fatalf("read deployment_group id: %v", err)
	}

	// Seed a configuration (mof_file holds the bytes the checksum is derived from).
	mof := []byte("mof-content")
	sum := sha256.Sum256(mof)
	ck := strings.ToUpper(hex.EncodeToString(sum[:]))
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('cfg', 'admin', ?)`, mof); err != nil {
		t.Fatalf("seed configuration_model: %v", err)
	}

	// 6 enrolled members: 3 validated (applied + Success), 1 applied + Failure, 2
	// not applied. Each is pinned to the ring via effective_group_id and linked to
	// the 'cfg' configuration (the aggregated progress resolves the config name via
	// agent_configurations before computing its checksum).
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("a%d", i)
		if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state, applied_config_checksum, effective_group_id) VALUES (?, ?, 'Success', ?, ?)`, id, "NODE-"+id, ck, gid); err != nil {
			t.Fatalf("seed validated agent %s: %v", id, err)
		}
		if _, err := db.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'cfg')`, id); err != nil {
			t.Fatalf("link config for %s: %v", id, err)
		}
	}
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state, applied_config_checksum, effective_group_id) VALUES ('a3', 'NODE-A3', 'Failure', ?, ?)`, ck, gid); err != nil {
		t.Fatalf("seed failed agent: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a3', 'cfg')`); err != nil {
		t.Fatalf("link config for a3: %v", err)
	}
	for _, id := range []string{"a4", "a5"} {
		if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, effective_group_id) VALUES (?, 'NODE-'+?, ?)`, id, strings.ToUpper(id), gid); err != nil {
			t.Fatalf("seed pending agent %s: %v", id, err)
		}
		if _, err := db.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'cfg')`, id); err != nil {
			t.Fatalf("link config for %s: %v", id, err)
		}
	}

	if err := SaveRolloutPolicy(db, "mssql", RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("SaveRolloutPolicy: %v", err)
	}

	// Live progress (the ring list source).
	prog, err := ComputeGroupProgress(db, gid)
	if err != nil {
		t.Fatalf("ComputeGroupProgress: %v", err)
	}
	if prog.Total != 6 || prog.Applied != 4 || prog.Validated != 3 {
		t.Fatalf("unexpected live progress: %+v (want total=6 applied=4 validated=3)", prog)
	}

	// Refresh the gate (as the monitor does) and read the materialized row.
	v := currentGroupVersion(db, gid)
	rev := currentConfigRevision(db)
	if _, err := ensureGroupGateRefreshed(db, "mssql", gid, "counters-ring", v, rev); err != nil {
		t.Fatalf("ensureGroupGateRefreshed: %v", err)
	}
	gate, err := GetGroupGate(db, gid)
	if err != nil {
		t.Fatalf("GetGroupGate: %v", err)
	}
	if gate.TotalMembers != prog.Total || gate.AppliedMembers != prog.Applied || gate.ValidatedMembers != prog.Validated {
		t.Fatalf("gate counters %d/%d/%d must match live progress %d/%d/%d",
			gate.AppliedMembers, gate.ValidatedMembers, gate.TotalMembers,
			prog.Applied, prog.Validated, prog.Total)
	}
	if gate.TotalMembers != 6 || gate.AppliedMembers != 4 || gate.ValidatedMembers != 3 {
		t.Fatalf("gate counters = %d/%d/%d, want applied=4 validated=3 total=6",
			gate.AppliedMembers, gate.ValidatedMembers, gate.TotalMembers)
	}
}

// TestMSSQL_QuarantineScan guards against scanning the agents.quarantined BIT
// column into an int (which the go-mssqldb driver rejects: it returns BIT as a
// Go bool). membershipCacheState is on the group-resolution hot path, so a
// regression here breaks every pull of an enrolled node on SQL Server. On SQLite
// the column is INTEGER and scans into int, so the SQLite tests never catch it.
func TestMSSQL_QuarantineScan(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	// quarantine_enabled defaults to 1 on a fresh install (no agent at migration
	// time), so the quarantine switch is on below.
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('q-0', 'node-q0')`); err != nil {
		t.Fatalf("seed agent q-0: %v", err)
	}

	// quarantined = 0 (bit), effective_group_id = NULL.
	gid, q, present, err := membershipCacheState(db, "q-0")
	if err != nil {
		t.Fatalf("membershipCacheState(q-0): %v (BIT quarantined must scan into bool)", err)
	}
	if !present || q || gid != nil {
		t.Fatalf("membershipCacheState(q-0) = gid=%v q=%v present=%v, want nil/false/true", gid, q, present)
	}
	if _, q, err := resolveAgentGroupCached(db, "q-0"); err != nil || q {
		t.Fatalf("resolveAgentGroupCached(q-0) err=%v q=%v, want err=nil q=false", err, q)
	}

	// Flip quarantined to 1.
	if _, err := db.Exec(`UPDATE agents SET quarantined=1 WHERE agent_id='q-0'`); err != nil {
		t.Fatalf("set quarantined=1: %v", err)
	}
	gid, q, present, err = membershipCacheState(db, "q-0")
	if err != nil {
		t.Fatalf("membershipCacheState(q-0 quarantined): %v", err)
	}
	if !present || !q || gid != nil {
		t.Fatalf("membershipCacheState(q-0 quarantined) = gid=%v q=%v present=%v, want nil/true/true", gid, q, present)
	}
	// The quarantine switch is on, so the hot path reports the node quarantined.
	if _, q, err := resolveAgentGroupCached(db, "q-0"); err != nil || !q {
		t.Fatalf("resolveAgentGroupCached(q-0 quarantined) err=%v q=%v, want err=nil q=true", err, q)
	}
}

// TestMSSQL_BackfillConfigApplyState verifies the startup backfill on a real SQL
// Server (spec §1.4 test 10): applied when applied_config_checksum equals the
// current target, pending when a configuration is linked and the checksum
// differs/is empty, unknown when none is linked — and that running it twice
// changes nothing (idempotent).
func TestMSSQL_BackfillConfigApplyState(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })

	sum := sha256.Sum256([]byte("v1-mof"))
	ck := strings.ToUpper(hex.EncodeToString(sum[:]))
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES (?, ?, ?)`, "cfg", "test", []byte("v1-mof")); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	// a1: config linked + applied checksum matches -> applied.
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state, applied_config_checksum) VALUES ('a1','n1','Success',?)`, ck); err != nil {
		t.Fatalf("seed a1: %v", err)
	}
	// a2: config linked + no applied checksum -> pending.
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES ('a2','n2','Success')`); err != nil {
		t.Fatalf("seed a2: %v", err)
	}
	// a3: no config -> unknown.
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES ('a3','n3','Success')`); err != nil {
		t.Fatalf("seed a3: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a1','cfg'),('a2','cfg')`); err != nil {
		t.Fatalf("link configs: %v", err)
	}

	assertApply := func(id, want string) {
		t.Helper()
		var got string
		if err := db.QueryRow(`SELECT config_apply_state FROM agents WHERE agent_id = ?`, id).Scan(&got); err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		if got != want {
			t.Fatalf("%s config_apply_state = %q, want %q", id, got, want)
		}
	}

	// Same order as InitDB: the checksums are filled first.
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("backfill mof_sha256: %v", err)
	}
	if err := BackfillConfigApplyState(db, "mssql"); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	assertApply("a1", ConfigApplyStateApplied)
	assertApply("a2", ConfigApplyStatePending)
	assertApply("a3", ConfigApplyStateUnknown)

	// Idempotent: a second run changes nothing.
	if err := BackfillConfigApplyState(db, "mssql"); err != nil {
		t.Fatalf("second backfill: %v", err)
	}
	assertApply("a1", ConfigApplyStateApplied)
	assertApply("a2", ConfigApplyStatePending)
	assertApply("a3", ConfigApplyStateUnknown)
}

// TestMSSQL_BackfillMofSHA256 verifies the item-8 mof_sha256 backfill on a real
// SQL Server: rows without the column value are filled with the correct SHA-256,
// and a second run changes nothing (spec §8.4).
func TestMSSQL_BackfillMofSHA256(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)

	// seed a configuration row the way pre-item-8 code did (no mof_sha256).
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('base', 'test', ?)`, []byte("document")); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	var got string
	if err := db.QueryRow(`SELECT mof_sha256 FROM configuration_model WHERE name = 'base'`).Scan(&got); err != nil {
		t.Fatalf("read mof_sha256: %v", err)
	}
	if want := MofSHA256([]byte("document")); got != want {
		t.Fatalf("mof_sha256 = %q, want %q", got, want)
	}

	// Idempotent.
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("second backfill: %v", err)
	}
	if err := db.QueryRow(`SELECT mof_sha256 FROM configuration_model WHERE name = 'base'`).Scan(&got); err != nil {
		t.Fatalf("re-read mof_sha256: %v", err)
	}
	if got != MofSHA256([]byte("document")) {
		t.Fatalf("second backfill changed mof_sha256 to %q", got)
	}
}

// TestMSSQL_WritePathSetsMofSHA256 verifies the store write paths (insert and
// update) persist mof_sha256 on a real SQL Server (spec §8.4).
func TestMSSQL_WritePathSetsMofSHA256(t *testing.T) {
	// The driver must be set: without it the store sends the dates as text, for SQLite.
	db := mssqlRolloutTestDB(t)

	name := "cfg"
	cm := &schema.ConfigurationModel{Name: name, UploadedBy: "admin", OriginalName: &name, MofFile: []byte("v1")}
	if err := CreateConfigurationModel(db, cm); err != nil {
		t.Fatalf("CreateConfigurationModel: %v", err)
	}
	var id int64
	if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = ?`, name).Scan(&id); err != nil {
		t.Fatalf("read id: %v", err)
	}
	var got string
	if err := db.QueryRow(`SELECT mof_sha256 FROM configuration_model WHERE id = ?`, id).Scan(&got); err != nil {
		t.Fatalf("read mof_sha256: %v", err)
	}
	if want := MofSHA256([]byte("v1")); got != want {
		t.Fatalf("insert mof_sha256 = %q, want %q", got, want)
	}

	// Update rewrites both the blob and the checksum.
	cm.ID = id
	cm.MofFile = []byte("v2")
	if _, err := UpdateConfigurationModel(db, cm); err != nil {
		t.Fatalf("UpdateConfigurationModel: %v", err)
	}
	if err := db.QueryRow(`SELECT mof_sha256 FROM configuration_model WHERE id = ?`, id).Scan(&got); err != nil {
		t.Fatalf("re-read mof_sha256: %v", err)
	}
	if want := MofSHA256([]byte("v2")); got != want {
		t.Fatalf("update mof_sha256 = %q, want %q", got, want)
	}
	// The previous MOF is kept as an old version, linked to the current one.
	if err := db.QueryRow(`SELECT o.mof_sha256 FROM configuration_model c JOIN configuration_model o ON o.id = c.previous_id WHERE c.id = ? AND o.original_name = ?`, id, name).Scan(&got); err != nil {
		t.Fatalf("read the old version: %v", err)
	}
	if want := MofSHA256([]byte("v1")); got != want {
		t.Fatalf("old version mof_sha256 = %q, want %q", got, want)
	}
	// The foreign key previous_id does not prevent the deletion of the old version.
	var oldID int64
	if err := db.QueryRow(`SELECT previous_id FROM configuration_model WHERE id = ?`, id).Scan(&oldID); err != nil {
		t.Fatalf("read previous_id: %v", err)
	}
	if err := DeleteConfigurationModel(db, oldID); err != nil {
		t.Fatalf("delete the old version: %v", err)
	}
}

// mssqlRolloutTestDB returns a fresh SQL Server database with config.Current set
// to the mssql driver, as the driver-conditional helpers of the store expect.
func mssqlRolloutTestDB(t *testing.T) *sql.DB {
	t.Helper()
	host, port, user, pass := mssqlTestConfig(t)
	db := mssqlFreshTestDB(t, user, pass, host, port)
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })
	return db
}

// TestMSSQL_DeploymentStatuses runs the deployment status queries (dates, BIT
// columns, derived tables) on a real SQL Server.
func TestMSSQL_ReleasedMof(t *testing.T) { checkReleasedMof(t, mssqlRolloutTestDB(t), "mssql") }

func TestMSSQL_MaintenanceVersion(t *testing.T) {
	checkMaintenanceVersion(t, mssqlRolloutTestDB(t), "mssql")
}

func TestMSSQL_UsedVersionIsNeverDeleted(t *testing.T) {
	checkUsedVersionIsNeverDeleted(t, mssqlRolloutTestDB(t), "mssql")
}

func TestMSSQL_DeploymentStatuses(t *testing.T) {
	checkDeploymentStatuses(t, mssqlRolloutTestDB(t), "mssql")
}

func TestMSSQL_FindPreEnrolment(t *testing.T) { checkFindPreEnrolment(t, mssqlRolloutTestDB(t)) }

func TestMSSQL_NodeIdentity(t *testing.T) { checkNodeIdentity(t, mssqlRolloutTestDB(t)) }

func TestMSSQL_RolloutConsoleOnly(t *testing.T) { checkRolloutConsoleOnly(t, mssqlRolloutTestDB(t)) }

func TestMSSQL_ConfigurationList(t *testing.T) {
	checkConfigurationList(t, mssqlRolloutTestDB(t))
}

// TestMSSQL_ApprovalSurvivesEnrolment: an approved ring stays open when a
// pre-enrolled node of the ring registers.
func TestMSSQL_ApprovalSurvivesEnrolment(t *testing.T) {
	checkApprovalSurvivesEnrolment(t, mssqlRolloutTestDB(t), "mssql")
}

// TestMSSQL_RefreshConfigApplyStateTx: assigning another configuration makes the
// node pending inside the caller's transaction.
func TestMSSQL_RefreshConfigApplyStateTx(t *testing.T) {
	checkRefreshConfigApplyStateTx(t, mssqlRolloutTestDB(t), "mssql")
}
