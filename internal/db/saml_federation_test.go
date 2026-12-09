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

	if err := BindSamlUserFederation(database, "sqlite", id, "https://idp", "subject-l", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", "l@example.test", "L", "S", "user"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	got, _, err := GetSamlUserByFederation(database, "https://idp", "subject-l")
	if err != nil || got != int(id) {
		t.Fatalf("expected the account to be resolvable by its new binding, got id=%d err=%v", got, err)
	}
}

func TestIsUnstableSAMLBindingFormat(t *testing.T) {
	cases := []struct {
		format string
		want   bool
	}{
		{"", true}, // legacy / unknown format
		{"urn:oasis:names:tc:SAML:2.0:nameid-format:transient", true},
		{"urn:oasis:names:tc:SAML:2.0:nameid-format:entity", true},
		{"URN:OASIS:NAMES:TC:SAML:2.0:NAMEID-FORMAT:TRANSIENT", true},
		{"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", false},
		{"urn:oasis:names:tc:SAML:1.1:nameid-format:emailaddress", false},
		{"urn:openinfraops:saml:subject:claim", false},
	}
	for _, c := range cases {
		if got := IsUnstableSAMLBindingFormat(c.format); got != c.want {
			t.Errorf("IsUnstableSAMLBindingFormat(%q)=%v, want %v", c.format, got, c.want)
		}
	}
}

func TestGetUnstableSamlUserByEmail_OnlyUnstableBindings(t *testing.T) {
	database := createSAMLTestDB(t)
	// A stable (persistent) binding must not be re-bindable by e-mail.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('S','Stable','stable@example.test','','user','saml','https://idp','s-stable','urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')`); err != nil {
		t.Fatalf("seed stable: %v", err)
	}
	if _, err := GetUnstableSamlUserByEmail(database, "stable@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected a stable binding to be non-rebindable, got %v", err)
	}
	// A transient binding (legacy, format unknown) IS re-bindable.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('T','Transient','trans@example.test','','user','saml','https://idp','s-trans','urn:oasis:names:tc:SAML:2.0:nameid-format:transient')`); err != nil {
		t.Fatalf("seed transient: %v", err)
	}
	if _, err := GetUnstableSamlUserByEmail(database, "trans@example.test"); err != nil {
		t.Fatalf("expected a transient binding to be rebindable, got %v", err)
	}
	// A local account must never match.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('L','Local','local@example.test','','admin','local')`); err != nil {
		t.Fatalf("seed local: %v", err)
	}
	if _, err := GetUnstableSamlUserByEmail(database, "local@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected a local account to never match, got %v", err)
	}
}

func TestRebindUnstableSamlUser_RebindsTransientBinding(t *testing.T) {
	database := createSAMLTestDB(t)
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('T','Transient','t@example.test','','user','saml','https://idp','old-transient','urn:oasis:names:tc:SAML:2.0:nameid-format:transient')`); err != nil {
		t.Fatalf("seed: %v", err)
	}

	newID, err := RebindUnstableSamlUser(database, "sqlite", "t@example.test", "https://idp", "object-id-123", "urn:openinfraops:saml:subject:claim", "T", "Transient", "admin")
	if err != nil {
		t.Fatalf("rebind: %v", err)
	}
	if newID == 0 {
		t.Fatalf("expected a non-zero id from rebind")
	}
	got, _, err := GetSamlUserByFederation(database, "https://idp", "object-id-123")
	if err != nil || got != int(newID) {
		t.Fatalf("expected the account to resolve by its new stable identity, got id=%d err=%v", got, err)
	}
	// It is now bound to a stable identity and so must NOT be re-bindable by e-mail.
	if _, err := GetUnstableSamlUserByEmail(database, "t@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected the re-bound account to be non-rebindable, got %v", err)
	}
}

func TestRebindUnstableSamlUser_DoesNotRebindStableBinding(t *testing.T) {
	database := createSAMLTestDB(t)
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('S','Stable','s@example.test','','user','saml','https://idp','s-stable','urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := RebindUnstableSamlUser(database, "sqlite", "s@example.test", "https://idp", "new-subject", "urn:openinfraops:saml:subject:claim", "S", "Stable", "user"); err != sql.ErrNoRows {
		t.Fatalf("expected a stable binding to not be re-bound, got %v", err)
	}
	// The account is unchanged.
	got, _, err := GetSamlUserByFederation(database, "https://idp", "s-stable")
	if err != nil || got == 0 {
		t.Fatalf("expected the stable account to be untouched, got id=%d err=%v", got, err)
	}
}
