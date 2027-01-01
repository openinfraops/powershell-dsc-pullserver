package store

// T3.C — out-of-band migration helpers, on SQLite.
//
// These tests prove the `migrate --out` / `migrate --check` contract:
//  1. playing a generated script leaves a v1.16.0 database in the SAME shape
//     (schema + schema_migrations bookkeeping) as a normal `Migrate`;
//  2. `--out` refuses to generate a file when agent_id values collide by case or
//     are not already canonical;
//  3. two runs of `--out` produce a byte-identical body (determinism);
//  4. `--check` finds a blocker on a collision fixture and none on a clean one;
//  5. the splitter `splitSQLBatches` handles GO / go / GO--comment / comment-GO /
//     no-GO / GO-inside-a-string.
//
// The SQL Server side of (1) is exercised on a real engine in
// mssql_integration_test.go (TestMSSQL_MigrateOutMatchesNormal).

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
)

// buildLegacyUpgradeDBCanonical is a pre-2.0 (v1.16.0) database with canonical
// (already lower-case) agent_id values, so `--out` is willing to generate a file
// for it. It is the fixture for the schema/bookkeeping equality test.
func buildLegacyUpgradeDBCanonical(t *testing.T) *sql.DB {
	t.Helper()
	conn := openTestSQLite(t)
	applyLegacySchema(t, conn)
	mustExecUpgrade(t, conn, `INSERT INTO agents (agent_id, node_name, state) VALUES ('abc-123', 'node-1', 'ready')`)
	mustExecUpgrade(t, conn, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('abc-123', 'env', 'prod')`)
	mustExecUpgrade(t, conn, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('abc-123', 'base')`)
	mustExecUpgrade(t, conn, `INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format)
		VALUES ('A', 'B', 'a@example.test', 'x', 'user', 'saml', 'https://idp', 'bound-1', 'urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress')`)
	return conn
}

// appliedChecksums returns the version -> checksum map, for comparing the
// bookkeeping left by a script against that of a normal Migrate.
func appliedChecksums(t *testing.T, db *sql.DB) map[int]string {
	t.Helper()
	applied, err := appliedMigrations(db)
	if err != nil {
		t.Fatalf("appliedMigrations: %v", err)
	}
	return applied
}

// playScriptAsDBA applies a generated migration script the way a DBA would with
// sqlcmd/sqlite3: split on the batch separator (GO) and run each non-empty batch
// on the same connection, WITHOUT wrapping the whole script in an extra
// transaction. This exercises the script's own BEGIN/COMMIT boundaries (each
// migration is its own transaction) rather than masking them behind a driver
// transaction, as execMigration would.
func playScriptAsDBA(t *testing.T, db *sql.DB, drv, body string) {
	t.Helper()
	for _, batch := range splitSQLBatches(body) {
		if strings.TrimSpace(batch) == "" {
			continue
		}
		if _, err := db.Exec(batch); err != nil {
			t.Fatalf("play batch %q: %v", batch, err)
		}
	}
}

func TestOut_MatchesNormalMigrate(t *testing.T) {
	// Upgraded by the normal runner.
	normal := buildLegacyUpgradeDBCanonical(t)
	if err := Migrate(normal, "sqlite"); err != nil {
		t.Fatalf("Migrate(normal): %v", err)
	}

	// Upgraded by playing the generated script (what a DBA would do).
	scripted := buildLegacyUpgradeDBCanonical(t)
	script, err := BuildMigrationScript(scripted, "sqlite")
	if err != nil {
		t.Fatalf("BuildMigrationScript: %v", err)
	}
	// A legacy (pre-2.0) DB is stamped with the baseline (v1) and has the 2.0.0
	// (v2), rc3 (v3), rc4 (v4), rc5 (v5) and 2.0.1 (v6 to v10) and 2.0.2 (v11, v12) and 2.0.3 (v13) migrations pending: one script with all of them.
	if len(script.Migrations) != 12 || script.Migrations[0].Version != 2 || script.Migrations[1].Version != 3 || script.Migrations[2].Version != 4 || script.Migrations[3].Version != 5 || script.Migrations[4].Version != 6 || script.Migrations[5].Version != 7 || script.Migrations[6].Version != 8 || script.Migrations[7].Version != 9 || script.Migrations[8].Version != 10 || script.Migrations[9].Version != 11 || script.Migrations[10].Version != 12 || script.Migrations[11].Version != 13 {
		t.Fatalf("expected migrations 0002 to 0013 to be pending for a legacy DB, got %+v", script.Migrations)
	}
	playScriptAsDBA(t, scripted, "sqlite", script.Body)

	// Schema must be identical.
	if got, want := sqliteSchemaDump(t, scripted), sqliteSchemaDump(t, normal); got != want {
		t.Fatalf("scripted schema differs from a normal migrate\n--- scripted ---\n%s\n--- normal ---\n%s", got, want)
	}

	// Bookkeeping must record the same version -> checksum pairs.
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

func TestOut_RefusesCaseCollision(t *testing.T) {
	db := buildLegacyCollisionDB(t) // 'AGENT-A' and 'agent-a'
	_, err := BuildMigrationScript(db, "sqlite")
	if err == nil {
		t.Fatalf("expected a refusal on a case collision, got nil")
	}
	if !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("error must mention refusing: %v", err)
	}
	if got := countTableRows(t, db, "agents"); got != 2 {
		t.Fatalf("agents rows = %d, want 2 (untouched on refusal)", got)
	}
}

func TestOut_RefusesNonCanonicalAgentID(t *testing.T) {
	db := buildLegacyUpgradeDB(t) // seeds 'AbC-123'
	_, err := BuildMigrationScript(db, "sqlite")
	if err == nil {
		t.Fatalf("expected a refusal on a non-canonical agent_id, got nil")
	}
	if !strings.Contains(err.Error(), "not canonical") {
		t.Fatalf("error must mention not canonical: %v", err)
	}
}

func TestOut_DeterministicBody(t *testing.T) {
	db := buildLegacyUpgradeDBCanonical(t)
	first, err := BuildMigrationScript(db, "sqlite")
	if err != nil {
		t.Fatalf("BuildMigrationScript (first): %v", err)
	}
	second, err := BuildMigrationScript(db, "sqlite")
	if err != nil {
		t.Fatalf("BuildMigrationScript (second): %v", err)
	}
	if first.Body != second.Body {
		t.Fatalf("--out body is not deterministic:\n--- first ---\n%s\n--- second ---\n%s", first.Body, second.Body)
	}
}

func TestOut_HeaderFieldsAndChecksum(t *testing.T) {
	db := buildLegacyUpgradeDBCanonical(t)
	out := t.TempDir() + "/upgrade.sql"
	if err := WriteMigrationScript(db, "sqlite", out); err != nil {
		t.Fatalf("WriteMigrationScript: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read script: %v", err)
	}
	header := string(data)
	for _, want := range []string{"Source version:", "Target version:", "Engine: SQLite", "Generated:", "SHA-256 of body:"} {
		if !strings.Contains(header, want) {
			t.Fatalf("header missing %q", want)
		}
	}
	// The SHA-256 in the header must hash exactly the body (the part after the
	// two blank lines that terminate the header).
	idx := strings.Index(header, "\n\n")
	if idx < 0 {
		t.Fatalf("no header/body separator")
	}
	body := header[idx+2:]
	script, err := BuildMigrationScript(db, "sqlite")
	if err != nil {
		t.Fatalf("BuildMigrationScript: %v", err)
	}
	if body != script.Body {
		t.Fatalf("written body differs from the computed body")
	}
	sum := sha256.Sum256([]byte(body))
	if !strings.Contains(header, hex.EncodeToString(sum[:])) {
		t.Fatalf("header SHA-256 does not match the body")
	}
}

func TestCheck_NonZeroOnCollision(t *testing.T) {
	db := buildLegacyCollisionDB(t)
	report, err := CheckMigrationReadiness(db, &config.DBConfig{Driver: "sqlite", Database: ":memory:"})
	if err != nil {
		t.Fatalf("CheckMigrationReadiness: %v", err)
	}
	if !report.HasBlockers {
		t.Fatalf("expected a blocker on a collision fixture, got none:\n%s", report.String())
	}
}

func TestCheck_ZeroOnClean(t *testing.T) {
	db := buildLegacyUpgradeDBCanonical(t)
	report, err := CheckMigrationReadiness(db, &config.DBConfig{Driver: "sqlite", Database: ":memory:"})
	if err != nil {
		t.Fatalf("CheckMigrationReadiness: %v", err)
	}
	if report.HasBlockers {
		t.Fatalf("no blocker expected on a clean fixture:\n%s", report.String())
	}
}

// TestOpenDBReadOnly_GeneratesFileWithoutModifyingDB proves the `--out` read-only
// guarantee on a real (file-backed) SQLite database: the connection is opened in
// mode=ro, the script is written to disk, and the database is left untouched (no
// schema_migrations table is created, the data is unchanged).
func TestOpenDBReadOnly_GeneratesFileWithoutModifyingDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "dsc.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open file db: %v", err)
	}
	defer db.Close()
	applyLegacySchema(t, db)
	mustExecUpgrade(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('abc-123', 'node-1', 'ready')`)

	ro, err := OpenDBReadOnly(&config.DBConfig{Driver: "sqlite", Database: dbPath})
	if err != nil {
		t.Fatalf("OpenDBReadOnly: %v", err)
	}
	defer ro.Close()

	out := filepath.Join(dir, "upgrade.sql")
	if err := WriteMigrationScript(ro, "sqlite", out); err != nil {
		t.Fatalf("WriteMigrationScript: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read script: %v", err)
	}
	if len(data) == 0 || !strings.Contains(string(data), "Migration 0002") {
		t.Fatalf("script missing expected migration content")
	}

	// The database must be untouched: schema_migrations must not exist and the
	// agent must still be present and canonical.
	var name string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&name); err == nil {
		t.Fatalf("read-only --out must not create schema_migrations")
	}
	var id string
	if err := db.QueryRow(`SELECT agent_id FROM agents`).Scan(&id); err != nil {
		t.Fatalf("read agent: %v", err)
	}
	if id != "abc-123" {
		t.Fatalf("agent_id = %q, want abc-123 (unchanged)", id)
	}
}
