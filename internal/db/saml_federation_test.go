package db

import (
	"database/sql"
	"strings"
	"testing"
)

// createSAMLTestDB creates an in-memory SQLite DB with the users table in its
// production shape including the federated columns.
func createSAMLTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if _, err := database.Exec(`CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		first_name TEXT NOT NULL,
		last_name TEXT NOT NULL,
		email TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_logon_date TIMESTAMP,
		role TEXT DEFAULT 'readonly',
		source TEXT DEFAULT 'local',
		saml_issuer TEXT,
		saml_subject TEXT,
		saml_subject_format TEXT
	)`); err != nil {
		t.Fatalf("create users: %v", err)
	}
	return database
}

func TestEnsureSAMLUsersSchema_AddsColumnsIdempotently(t *testing.T) {
	database := createSAMLTestDB(t)
	// First run adds the columns/index (they already exist here, so it is a
	// no-op and must not error).
	if err := EnsureSAMLUsersSchema(database, "sqlite"); err != nil {
		t.Fatalf("EnsureSAMLUsersSchema: %v", err)
	}
	// Run again to prove idempotency.
	if err := EnsureSAMLUsersSchema(database, "sqlite"); err != nil {
		t.Fatalf("EnsureSAMLUsersSchema (2nd): %v", err)
	}
}

func TestSAMLFederationSchemaStatements_MSSQLGuarded(t *testing.T) {
	stmts := samlUsersSchemaStatements("mssql")
	if len(stmts) != 4 {
		t.Fatalf("expected 4 statements, got %d", len(stmts))
	}
	for _, s := range stmts {
		if !strings.Contains(s, "IF NOT EXISTS") {
			t.Errorf("mssql statement must be guarded with IF NOT EXISTS: %q", s)
		}
	}
	// The index must be filtered to non-NULL rows so local users are unconstrained.
	if !strings.Contains(stmts[3], "WHERE saml_issuer IS NOT NULL AND saml_subject IS NOT NULL") {
		t.Errorf("mssql index must be filtered on non-NULL federated identity: %q", stmts[3])
	}
}

func TestSAMLFederationSchemaStatements_SQLite(t *testing.T) {
	stmts := samlUsersSchemaStatements("sqlite")
	if len(stmts) != 4 {
		t.Fatalf("expected 4 statements, got %d", len(stmts))
	}
	if !strings.Contains(stmts[3], "IF NOT EXISTS") {
		t.Errorf("sqlite index should be idempotent: %q", stmts[3])
	}
}

func TestGetSamlUserByFederation_ResolvesByImmutableIdentity(t *testing.T) {
	database := createSAMLTestDB(t)
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject) VALUES (?, ?, ?, '', 'user', 'saml', ?, ?)`,
		"Sam", "Ple", "a@example.test", "https://idp", "subject-a"); err != nil {
		t.Fatalf("seed: %v", err)
	}

	id, active, err := GetSamlUserByFederation(database, "https://idp", "subject-a")
	if err != nil || id == 0 || !active {
		t.Fatalf("expected to resolve subject-a, got id=%d active=%v err=%v", id, active, err)
	}

	// A different subject must NOT resolve to the account (mutable-email binding).
	if _, _, err := GetSamlUserByFederation(database, "https://idp", "subject-b"); err != sql.ErrNoRows {
		t.Fatalf("expected sql.ErrNoRows for a different subject, got %v", err)
	}
}


