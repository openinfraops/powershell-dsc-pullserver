package app

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	_ "modernc.org/sqlite"
)

const testIDPIssuer = "https://idp.example.com"

// migrateEnv sets up a migrated temp-file SQLite DB, a config.json pointing at it
// (via the DSC_CONFIG env var) and the CLI args (--email / --issuer), and returns
// the DB path so the caller can assert the resulting binding. When seed is true it
// inserts a pending (migration-eligible) SAML account for email. It restores
// os.Args and the env var on teardown.
func migrateEnv(t *testing.T, email string, seed bool) string {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "app.db")

	// Create + migrate the DB, seed the SAML account, close it.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := store.Migrate(db, "sqlite"); err != nil {
		db.Close()
		t.Fatalf("migrate: %v", err)
	}
	if seed {
		insertSamlUser(t, db, email)
	}
	db.Close()

	cfg := map[string]interface{}{
		"database": map[string]interface{}{
			"driver": "sqlite",
			"name":   filepath.ToSlash(dbPath),
		},
	}
	cfgBytes, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	oldEnv, hadEnv := os.LookupEnv("DSC_CONFIG")
	os.Setenv("DSC_CONFIG", filepath.ToSlash(cfgPath))
	t.Cleanup(func() {
		if hadEnv {
			os.Setenv("DSC_CONFIG", oldEnv)
		} else {
			os.Unsetenv("DSC_CONFIG")
		}
	})

	oldArgs := os.Args
	os.Args = []string{"DSC-Admin-Console", "migrate-saml-account", "-email=" + email, "-issuer=" + testIDPIssuer}
	t.Cleanup(func() { os.Args = oldArgs })

	return dbPath
}

func insertSamlUser(t *testing.T, db *sql.DB, email string) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_subject, saml_subject_format, saml_subject_pending, saml_subject_pending_format) VALUES ('Saml','User',?, 'x', 'user', 'saml', NULL, NULL, 'stable-subject', NULL)`, email)
	if err != nil {
		t.Fatalf("seed SAML user: %v", err)
	}
}

func readMap(t *testing.T, db *sql.DB, email string) (issuer, subject, format string, hasPending bool) {
	t.Helper()
	var pending sql.NullString
	err := db.QueryRow(`SELECT COALESCE(saml_issuer,''), COALESCE(saml_subject,''), COALESCE(saml_subject_format,''), saml_subject_pending FROM users WHERE email = ?`, email).
		Scan(&issuer, &subject, &format, &pending)
	if err != nil {
		t.Fatalf("read user binding: %v", err)
	}
	return issuer, subject, format, pending.Valid && pending.String != ""
}

func openMigrated(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// TestRunMigrateSamlAccountHappyPath migrates a pending SAML account to an
// immutable federated identity: issuer+subject are bound, the pending subject is
// cleared, and an audit row is written.
func TestRunMigrateSamlAccountHappyPath(t *testing.T) {
	dbPath := migrateEnv(t, "saml@x.local", true)
	if rc := RunMigrateSamlAccount(); rc != 0 {
		t.Fatalf("RunMigrateSamlAccount = %d, want 0", rc)
	}

	db := openMigrated(t, dbPath)
	issuer, subject, format, hasPending := readMap(t, db, "saml@x.local")
	if issuer != testIDPIssuer {
		t.Errorf("issuer = %q, want %q", issuer, testIDPIssuer)
	}
	if subject != "stable-subject" {
		t.Errorf("subject = %q, want stable-subject", subject)
	}
	if format != samlSubjectFormatClaim {
		t.Errorf("subject-source format = %q, want %q", format, samlSubjectFormatClaim)
	}
	if hasPending {
		t.Error("saml_subject_pending must be cleared after promotion")
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'saml.migration.promoted'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("expected 1 saml.migration.promoted audit row, got %d (err=%v)", n, err)
	}
}

// TestRunMigrateSamlAccountRefusesUnknown: an unknown account is refused (fail
// closed) and nothing is modified.
// TestRunMigrateSamlAccountRefusesUnknown: a non-existent account is refused
// (fail closed) and nothing is modified.
func TestRunMigrateSamlAccountRefusesUnknown(t *testing.T) {
	dbPath := migrateEnv(t, "nobody@x.local", false)
	if rc := RunMigrateSamlAccount(); rc != 1 {
		t.Fatalf("RunMigrateSamlAccount = %d, want 1 (refusal)", rc)
	}
	// Nothing was bound.
	db := openMigrated(t, dbPath)
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM users WHERE saml_subject IS NOT NULL`).Scan(&n)
	if n != 0 {
		t.Fatalf("an unknown account must not be bound (count=%d)", n)
	}
}

// TestRunMigrateSamlAccountRefusesAlreadyBound: an account already bound to a
// stable identity is refused (fail closed) and its binding is left untouched.
func TestRunMigrateSamlAccountRefusesAlreadyBound(t *testing.T) {
	dbPath := migrateEnv(t, "bound@x.local", true)
	db := openMigrated(t, dbPath)
	// Bind it to a stable identity first, so it is no longer migration-eligible.
	if _, err := db.Exec(`UPDATE users SET saml_subject='existing-subject', saml_subject_format='urn:oasis:names:tc:saml:1.1:nameid-format:persistent' WHERE email='bound@x.local'`); err != nil {
		t.Fatalf("bind account: %v", err)
	}
	db.Close()

	if rc := RunMigrateSamlAccount(); rc != 1 {
		t.Fatalf("RunMigrateSamlAccount = %d, want 1 (already bound)", rc)
	}
	db = openMigrated(t, dbPath)
	issuer, subject, _, _ := readMap(t, db, "bound@x.local")
	if subject != "existing-subject" {
		t.Fatalf("already-bound subject overwritten: subject=%q", subject)
	}
	if issuer != "" {
		t.Fatalf("already-bound account must not acquire a new issuer: %q", issuer)
	}
}

// TestRunMigrateSamlAccountIdempotent: promoting the same account twice is a
// no-op on the second call (fail closed, returns non-zero, nothing re-bound).
func TestRunMigrateSamlAccountIdempotent(t *testing.T) {
	dbPath := migrateEnv(t, "saml@x.local", true)
	if rc := RunMigrateSamlAccount(); rc != 0 {
		t.Fatalf("first run = %d, want 0", rc)
	}
	// Second run: the account is now bound -> refusal.
	if rc := RunMigrateSamlAccount(); rc != 1 {
		t.Fatalf("second run = %d, want 1 (already bound)", rc)
	}
	db := openMigrated(t, dbPath)
	issuer, subject, _, _ := readMap(t, db, "saml@x.local")
	if issuer != testIDPIssuer || subject != "stable-subject" {
		t.Fatalf("binding changed on second run: issuer=%q subject=%q", issuer, subject)
	}
}

// TestGetMigratableSamlAccountByEmail covers the store lookup used by the CLI: a
// pending (migration-eligible) account is found; a local account is not.
func TestGetMigratableSamlAccountByEmail(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db, "sqlite"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	insertSamlUser(t, db, "saml@x.local")
	// A local account (source local) is not migration-eligible.
	if _, err := db.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES ('Local','User','local@x.local','x','user','local')`); err != nil {
		t.Fatalf("seed local user: %v", err)
	}

	acct, err := store.GetMigratableSamlAccountByEmail(db, "saml@x.local")
	if err != nil {
		t.Fatalf("eligible saml account should be found: %v", err)
	}
	if acct.Email != "saml@x.local" || acct.PendingSubject != "stable-subject" {
		t.Fatalf("unexpected migratable account: %+v", acct)
	}

	if _, err := store.GetMigratableSamlAccountByEmail(db, "local@x.local"); err != sql.ErrNoRows {
		t.Fatalf("local account must not be migration-eligible, got err=%v", err)
	}
}
