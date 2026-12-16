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
		saml_subject_format TEXT,
		saml_subject_pending TEXT,
		saml_subject_pending_format TEXT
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
	if len(stmts) != 6 {
		t.Fatalf("expected 6 statements, got %d", len(stmts))
	}
	for _, s := range stmts {
		if !strings.Contains(s, "IF NOT EXISTS") {
			t.Errorf("mssql statement must be guarded with IF NOT EXISTS: %q", s)
		}
	}
	// The pending columns must be added before the index.
	if !strings.Contains(stmts[3], "saml_subject_pending") {
		t.Errorf("mssql must add saml_subject_pending before the index: %q", stmts[3])
	}
	// The index must be filtered to non-NULL rows so local users are unconstrained.
	if !strings.Contains(stmts[5], "WHERE saml_issuer IS NOT NULL AND saml_subject IS NOT NULL") {
		t.Errorf("mssql index must be filtered on non-NULL federated identity: %q", stmts[5])
	}
}

func TestSAMLFederationSchemaStatements_SQLite(t *testing.T) {
	stmts := samlUsersSchemaStatements("sqlite")
	if len(stmts) != 6 {
		t.Fatalf("expected 6 statements, got %d", len(stmts))
	}
	if !strings.Contains(stmts[5], "IF NOT EXISTS") {
		t.Errorf("sqlite index should be idempotent: %q", stmts[5])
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

func TestIsMigrationEligibleSAMLBinding(t *testing.T) {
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
		if got := IsMigrationEligibleSAMLBinding(c.format); got != c.want {
			t.Errorf("IsMigrationEligibleSAMLBinding(%q)=%v, want %v", c.format, got, c.want)
		}
	}
}

func TestGetLegacySamlUserByEmail_OnlyEligibleRows(t *testing.T) {
	database := createSAMLTestDB(t)
	// A stable-bound account must never be matched by the legacy lookup.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('B','Bound','bound@example.test','','user','saml','https://idp','subject-x','urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')`); err != nil {
		t.Fatalf("seed bound: %v", err)
	}
	if _, err := GetLegacySamlUserByEmail(database, "bound@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected a stable-bound account to be non-eligible, got %v", err)
	}
	// A local account must never match.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('L','Local','local@example.test','','admin','local')`); err != nil {
		t.Fatalf("seed local: %v", err)
	}
	if _, err := GetLegacySamlUserByEmail(database, "local@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected a local account to never match, got %v", err)
	}
	// An unbound legacy SAML account IS eligible.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('L','S','legacy@example.test','','user','saml')`); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	id, err := GetLegacySamlUserByEmail(database, "legacy@example.test")
	if err != nil || id == 0 {
		t.Fatalf("expected the unbound legacy account to be eligible, got id=%d err=%v", id, err)
	}
}

func TestCapturePendingPromoteAndList(t *testing.T) {
	database := createSAMLTestDB(t)
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('T','Transient','t@example.test','','user','saml')`); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	id, err := GetLegacySamlUserByEmail(database, "t@example.test")
	if err != nil {
		t.Fatalf("resolve legacy: %v", err)
	}

	// Capture the stable subject (non-authoritative).
	if err := CaptureSamlPendingSubject(database, id, "object-id-123", samlSubjectFormatClaim); err != nil {
		t.Fatalf("capture: %v", err)
	}
	// The account must still NOT be bound to a stable identity.
	if _, _, err := GetSamlUserByFederation(database, "https://idp", "object-id-123"); err != sql.ErrNoRows {
		t.Fatalf("capture must not change the authoritative binding, got %v", err)
	}
	// It is listed as migratable with the captured pending subject.
	list, err := ListMigratableSamlAccounts(database)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 || list[0].PendingSubject != "object-id-123" {
		t.Fatalf("expected one migratable account with the captured pending subject, got %+v", list)
	}

	// Promote (seal) the explicit migration.
	if err := PromoteSamlBinding(database, int64(id), "https://idp", "object-id-123", samlSubjectFormatClaim); err != nil {
		t.Fatalf("promote: %v", err)
	}
	got, _, err := GetSamlUserByFederation(database, "https://idp", "object-id-123")
	if err != nil || got != id {
		t.Fatalf("expected the account to resolve by its new stable identity, got id=%d err=%v", got, err)
	}
	// It is no longer migratable (bound to a stable identity).
	if _, err := GetMigratableSamlAccountByEmail(database, "t@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected a promoted account to be non-migratable, got %v", err)
	}
	if list, _ = ListMigratableSamlAccounts(database); len(list) != 0 {
		t.Fatalf("expected no migratable accounts after promotion, got %+v", list)
	}
	// Pending is cleared.
	var pending sql.NullString
	if err := database.QueryRow(`SELECT saml_subject_pending FROM users WHERE id = ?`, id).Scan(&pending); err != nil {
		t.Fatalf("query pending: %v", err)
	}
	if pending.Valid && pending.String != "" {
		t.Fatalf("pending must be cleared after promotion, got %q", pending.String)
	}
}

func TestPromoteSamlBinding_FailsClosedOnStableBinding(t *testing.T) {
	database := createSAMLTestDB(t)
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('S','Stable','s@example.test','','user','saml','https://idp','s-stable','urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// A stable-bound account is not eligible: the lookup refuses it.
	if _, err := GetMigratableSamlAccountByEmail(database, "s@example.test"); err != sql.ErrNoRows {
		t.Fatalf("expected a stable-bound account to be non-migratable, got %v", err)
	}
	// The account is unchanged.
	got, _, _ := GetSamlUserByFederation(database, "https://idp", "s-stable")
	if got == 0 {
		t.Fatalf("expected the stable account to be untouched")
	}
}


