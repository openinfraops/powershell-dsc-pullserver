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
		saml_subject TEXT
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
	if len(stmts) != 3 {
		t.Fatalf("expected 3 statements, got %d", len(stmts))
	}
	for _, s := range stmts {
		if !strings.Contains(s, "IF NOT EXISTS") {
			t.Errorf("mssql statement must be guarded with IF NOT EXISTS: %q", s)
		}
	}
	// The index must be filtered to non-NULL rows so local users are unconstrained.
	if !strings.Contains(stmts[2], "WHERE saml_issuer IS NOT NULL AND saml_subject IS NOT NULL") {
		t.Errorf("mssql index must be filtered on non-NULL federated identity: %q", stmts[2])
	}
}

func TestSAMLFederationSchemaStatements_SQLite(t *testing.T) {
	stmts := samlUsersSchemaStatements("sqlite")
	if len(stmts) != 3 {
		t.Fatalf("expected 3 statements, got %d", len(stmts))
	}
	if !strings.Contains(stmts[2], "IF NOT EXISTS") {
		t.Errorf("sqlite index should be idempotent: %q", stmts[2])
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

func TestGetBindinglessSamlUserByEmail_OnlyUnboundSamlRows(t *testing.T) {
	database := createSAMLTestDB(t)
	// A bound SAML account with this e-mail must NOT be matched by the bridge
	// (it is already bound to an immutable identity).
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject) VALUES ('B', 'Bound', 'x@example.test', '', 'user', 'saml', 'https://idp', 'subject-x')`); err != nil {
		t.Fatalf("seed bound saml: %v", err)
	}
	if _, err := GetBindinglessSamlUserByEmail(database, "x@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected no bindingless match for an already-bound SAML account, got %v", err)
	}

	// A local account with this e-mail must also never be matched.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('L', 'Local', 'local@example.test', '', 'admin', 'local')`); err != nil {
		t.Fatalf("seed local: %v", err)
	}
	if _, err := GetBindinglessSamlUserByEmail(database, "local@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected no bindingless match for a local account, got %v", err)
	}

	// An unbound legacy SAML account IS migrated.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_subject) VALUES ('L','S','legacy@example.test','','user','saml','')`); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	id, err := GetBindinglessSamlUserByEmail(database, "legacy@example.test")
	if err != nil || id == 0 {
		t.Fatalf("expected to find the bindingless legacy account, got id=%d err=%v", id, err)
	}
}

func TestBindSamlUserFederation_SetsImmutableBinding(t *testing.T) {
	database := createSAMLTestDB(t)
	res, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('L','S','l@example.test','','user','saml')`)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	id, _ := res.LastInsertId()

	if err := BindSamlUserFederation(database, "sqlite", id, "https://idp", "subject-l", "l@example.test", "L", "S", "user"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	got, _, err := GetSamlUserByFederation(database, "https://idp", "subject-l")
	if err != nil || got != int(id) {
		t.Fatalf("expected the account to be resolvable by its new binding, got id=%d err=%v", got, err)
	}
}
