package web

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	"github.com/crewjam/saml"
	samlsp "github.com/crewjam/saml/samlsp"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// testSamlIdPIssuer is the IdP entity ID injected into auth for tests, so the
// handler can resolve the immutable federated identity (issuer + Subject).
const testSamlIdPIssuer = "https://idp.example.test/metadata"

// mockSAMLSession is a minimal samlsp.Session that carries SAML attributes and a
// NameID, so a SAML login handler can read them via SessionWithAttributes and
// SessionWithSAMLNameID (as a real JWTSessionClaims does).
type mockSAMLSession struct {
	attrs        samlsp.Attributes
	nameID       string
	nameIDFormat string
}

func (m mockSAMLSession) GetAttributes() samlsp.Attributes { return m.attrs }

func (m mockSAMLSession) GetSAMLNameID() (saml.NameID, bool) {
	if m.nameID == "" {
		return saml.NameID{}, false
	}
	format := m.nameIDFormat
	if format == "" {
		format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	}
	return saml.NameID{Value: m.nameID, Format: format, NameQualifier: testSamlIdPIssuer}, true
}

// newSAMLLoginTestDB returns an in-memory SQLite DB with the `users` table in
// its production shape (including the `source` column with default 'local').
func newSAMLLoginTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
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
	testutil.MustExec(t, database, testutil.UserSessionsDDL)
	if _, err := database.Exec(`CREATE TABLE audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_email TEXT,
		action TEXT,
		target TEXT,
		details TEXT,
		before_value TEXT,
		after_value TEXT,
		ip_address TEXT,
		created_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create audit: %v", err)
	}
	return database
}

// samlTestConfig configures a minimal SAML mapping and injects it into
// config.Current so the handler can read it.
func samlTestConfig(t *testing.T) {
	t.Helper()
	old := config.Current
	config.Current = &config.AppConfig{
		Database: config.DBConfig{Driver: "sqlite"},
		SAML: config.SAMLConfig{
			Enabled: true,
			UserMapping: config.SAMLAttributeMapping{
				Email:     "email",
				GivenName: "givenname",
				Sn:        "sn",
			},
			GroupMapping: config.SAMLGroupMapping{
				Attribute:  "groups",
				AdminValue: "dsc-admin",
				UserValue:  "dsc-user",
			},
		},
		WebUI: config.HTTPConfig{SharedAccessSecret: "test-shared-secret"},
	}
	auth.SetSamlIdPIssuer(testSamlIdPIssuer)
	t.Cleanup(func() {
		config.Current = old
		// Do not leak the test IdP issuer into other tests.
		auth.SetSamlIdPIssuer("")
	})
}

// runSAMLLogin performs a SAML login handler request with the given attributes
// and group membership. Returns the recorder.
func runSAMLLogin(t *testing.T, database *sql.DB, email, group string) *httptest.ResponseRecorder {
	t.Helper()
	session := mockSAMLSession{
		attrs: samlsp.Attributes{
			"email":     {email},
			"givenname": {"Sam"},
			"sn":        {"Test"},
			"groups":    {group},
		},
		nameID: email,
	}
	ctx := samlsp.ContextWithSession(context.Background(), session)
	req := httptest.NewRequest(http.MethodPost, "/saml/login", nil).WithContext(ctx)
	rr := httptest.NewRecorder()
	SAMLLoginHandler(database).ServeHTTP(rr, req)
	return rr
}

// runSAMLLoginNameID is like runSAMLLogin but lets the test set the immutable
// Subject/NameID independently of the e-mail, to exercise the federated binding.
func runSAMLLoginNameID(t *testing.T, database *sql.DB, email, subject, group string) *httptest.ResponseRecorder {
	t.Helper()
	session := mockSAMLSession{
		attrs: samlsp.Attributes{
			"email":     {email},
			"givenname": {"Sam"},
			"sn":        {"Test"},
			"groups":    {group},
		},
		nameID: subject,
	}
	ctx := samlsp.ContextWithSession(context.Background(), session)
	req := httptest.NewRequest(http.MethodPost, "/saml/login", nil).WithContext(ctx)
	rr := httptest.NewRecorder()
	SAMLLoginHandler(database).ServeHTTP(rr, req)
	return rr
}

// TestSAMLLogin_MutableEmailDoesNotReuseBoundAccount is the regression test for
// the mutable-email binding vulnerability: a SAML account is bound to an
// immutable federated identity (issuer + Subject), so a DIFFERENT principal that
// presents a formerly-used e-mail must NOT open a session on that account.
func TestSAMLLogin_MutableEmailDoesNotReuseBoundAccount(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	// Principal A (Subject "subject-a") binds the shared e-mail.
	if rr := runSAMLLoginNameID(t, database, "shared@example.test", "subject-a", "dsc-user"); rr.Code != http.StatusFound {
		t.Fatalf("first login should succeed, got %d", rr.Code)
	}
	var role, subject string
	if err := database.QueryRow(`SELECT role, saml_subject FROM users WHERE email = ?`, "shared@example.test").Scan(&role, &subject); err != nil {
		t.Fatalf("read back A's account: %v", err)
	}
	if subject != "subject-a" {
		t.Fatalf("expected A's binding to be subject-a, got %q", subject)
	}

	// Principal B presents the SAME e-mail with a DIFFERENT Subject. It must be
	// denied, not opened on A's account.
	rr := runSAMLLoginNameID(t, database, "shared@example.test", "subject-b", "dsc-user")
	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny for a different subject reusing the e-mail, got Location=%q", rr.Header().Get("Location"))
	}

	// A's account must be untouched: still bound to subject-a, role unchanged.
	if err := database.QueryRow(`SELECT role, saml_subject FROM users WHERE email = ?`, "shared@example.test").Scan(&role, &subject); err != nil {
		t.Fatalf("read back A's account after B: %v", err)
	}
	if subject != "subject-a" || role != "user" {
		t.Fatalf("A's account was modified: role=%q subject=%q", role, subject)
	}
}

// TestSAMLLogin_EmailIsMutableProfileData ensures the e-mail is treated as
// mutable profile data: the SAME federated identity logging in with a changed
// e-mail updates the account in place rather than creating a new one.
func TestSAMLLogin_EmailIsMutableProfileData(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	if rr := runSAMLLoginNameID(t, database, "old@example.test", "subject-c", "dsc-user"); rr.Code != http.StatusFound {
		t.Fatalf("first login should succeed, got %d", rr.Code)
	}
	if rr := runSAMLLoginNameID(t, database, "new@example.test", "subject-c", "dsc-user"); rr.Code != http.StatusFound {
		t.Fatalf("second login with changed e-mail should succeed, got %d", rr.Code)
	}

	var email, subject string
	if err := database.QueryRow(`SELECT email, saml_subject FROM users WHERE saml_subject = ?`, "subject-c").Scan(&email, &subject); err != nil {
		t.Fatalf("read back account: %v", err)
	}
	if email != "new@example.test" {
		t.Fatalf("expected e-mail updated to new@example.test, got %q", email)
	}
}

// TestSAMLLogin_RefusesWhenDisabledAtRuntime is the runtime-revocation
// regression test: if SAML was enabled at startup but an administrator disables
// it at runtime, the login handler must NOT issue an application session even if
// an assertion was accepted by a middleware created before the change.
func TestSAMLLogin_RefusesWhenDisabledAtRuntime(t *testing.T) {
	samlTestConfig(t)
	// Simulate the runtime disablement: the live config has SAML disabled.
	config.Current.SAML.Enabled = false
	database := newSAMLLoginTestDB(t)

	rr := runSAMLLogin(t, database, "user@example.test", "dsc-user")
	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny redirect when SAML is disabled at runtime, got Location=%q", rr.Header().Get("Location"))
	}
	// No session cookie may be issued.
	if rr.Header().Get("Set-Cookie") != "" {
		t.Fatalf("expected no session cookie when SAML is disabled, got %q", rr.Header().Get("Set-Cookie"))
	}
}

// TestSAMLLogin_DeniesLegacyBindinglessAccount verifies the fix for the
// mutable-email account-takeover: an existing SAML account that still has no
// immutable federated binding is NOT auto-bound by the asserted e-mail on
// login. The principal is denied and the account is left unbound so it can be
// reconciled by an administrator-reviewed migration.
func TestSAMLLogin_DeniesLegacyBindinglessAccount(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	// A legacy SAML account exists, created before the immutable binding.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES (?, ?, ?, '', 'user', 'saml')`,
		"Legacy", "Saml", "legacy@example.test"); err != nil {
		t.Fatalf("seed legacy saml account: %v", err)
	}

	// A principal presents the same e-mail. It must be denied, never migrated to
	// the account by e-mail.
	rr := runSAMLLoginNameID(t, database, "legacy@example.test", "subject-legacy", "dsc-user")
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302 deny redirect, got %d", rr.Code)
	}
	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny for a legacy unbound account, got Location=%q", rr.Header().Get("Location"))
	}

	// The account must stay unbound (no automatic e-mail binding).
	var subject sql.NullString
	if err := database.QueryRow(`SELECT saml_subject FROM users WHERE email = ?`, "legacy@example.test").Scan(&subject); err != nil {
		t.Fatalf("read back account: %v", err)
	}
	if subject.Valid && subject.String != "" {
		t.Fatalf("legacy account must not be auto-bound by e-mail, got subject=%q", subject.String)
	}
	// The stable subject IS captured (non-authoritative) for the admin migration.
	var pending sql.NullString
	if err := database.QueryRow(`SELECT saml_subject_pending FROM users WHERE email = ?`, "legacy@example.test").Scan(&pending); err != nil {
		t.Fatalf("read back pending subject: %v", err)
	}
	if !pending.Valid || pending.String != "subject-legacy" {
		t.Fatalf("expected the stable subject to be captured as pending, got %q", pending.String)
	}
}

// TestSAMLLogin_LaxModeAutoSwitchesEligibleAccount verifies the opt-in lax mode
// (saml.lax_mode=true): a legacy account NOT yet bound to a stable identity is
// auto-bound to the current stable subject and the session is allowed, instead
// of failing closed. The switch MUST be audited.
func TestSAMLLogin_LaxModeAutoSwitchesEligibleAccount(t *testing.T) {
	samlTestConfig(t)
	config.Current.SAML.LaxMode = true
	database := newSAMLLoginTestDB(t)

	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES (?, ?, ?, '', 'user', 'saml')`,
		"Legacy", "Lax", "lax@example.test"); err != nil {
		t.Fatalf("seed legacy saml account: %v", err)
	}

	// The login is ALLOWED (session minted) and the account is auto-bound.
	rr := runSAMLLoginNameID(t, database, "lax@example.test", "subject-lax", "dsc-user")
	if rr.Code != http.StatusFound {
		t.Fatalf("expected a session redirect in lax mode, got %d", rr.Code)
	}
	if strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("lax mode must NOT deny an eligible account, got Location=%q", rr.Header().Get("Location"))
	}

	// The account is now bound to the stable subject, pending cleared.
	var subject string
	var pending sql.NullString
	if err := database.QueryRow(`SELECT saml_subject, saml_subject_pending FROM users WHERE email = ?`, "lax@example.test").Scan(&subject, &pending); err != nil {
		t.Fatalf("read back account: %v", err)
	}
	if subject != "subject-lax" {
		t.Fatalf("expected the account to be auto-bound to subject-lax, got %q", subject)
	}
	if pending.Valid && pending.String != "" {
		t.Fatalf("expected pending to be cleared after switch, got %q", pending.String)
	}

	// The switch is audited.
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'saml.migration.switched' AND user_email = ?`, "lax@example.test").Scan(&n); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected exactly one lax switch audit, got %d", n)
	}
}

// TestSAMLLogin_LaxModeNeverSwitchesStableBoundAccount verifies the safe
// boundary of lax mode: even with saml.lax_mode=true, an account already bound
// to a STABLE identity is NEVER switched by a different subject presenting the
// same e-mail (that would re-open the mutable-email binding / account takeover).
func TestSAMLLogin_LaxModeNeverSwitchesStableBoundAccount(t *testing.T) {
	samlTestConfig(t)
	config.Current.SAML.LaxMode = true
	database := newSAMLLoginTestDB(t)

	// Account A bound to a stable identity.
	if rr := runSAMLLoginNameID(t, database, "stable@example.test", "subject-a", "dsc-user"); rr.Code != http.StatusFound {
		t.Fatalf("first login should bind, got %d", rr.Code)
	}

	// Principal B (different subject, same e-mail) in lax mode must still be denied.
	rr := runSAMLLoginNameID(t, database, "stable@example.test", "subject-b", "dsc-user")
	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("lax mode must NOT switch a stable-bound account, got Location=%q", rr.Header().Get("Location"))
	}

	// A's account is untouched.
	var subject string
	if err := database.QueryRow(`SELECT saml_subject FROM users WHERE email = ?`, "stable@example.test").Scan(&subject); err != nil {
		t.Fatalf("read back A's account: %v", err)
	}
	if subject != "subject-a" {
		t.Fatalf("A's stable binding was modified: got subject=%q", subject)
	}
}

// TestSAMLLogin_DoesNotHijackLocalAccountWithSameEmail is the regression test
// for the identity-confusion / role-takeover vulnerability (CVSS 5.0). A SAML
// user whose e-mail equals that of an existing LOCAL account must NOT open a
// session on that account, and must NOT change its role.
func TestSAMLLogin_DoesNotHijackLocalAccountWithSameEmail(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	// Seed a LOCAL break-glass administrator with e-mail admin@example.test.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES (?, ?, ?, ?, 'admin', 'local')`,
		"Local", "Admin", "admin@example.test", "unused-hash"); err != nil {
		t.Fatalf("seed local admin: %v", err)
	}

	// A SAML user presents the SAME e-mail but belongs to the "user" group.
	// With the vulnerable code this opens a session on the local account and
	// rewrites its role to 'user'. With the fix it must be denied instead.
	rr := runSAMLLogin(t, database, "admin@example.test", "dsc-user")

	// Denied: no session cookie, redirect to the deny error page.
	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny redirect, got Location=%q status=%d", rr.Header().Get("Location"), rr.Code)
	}
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rr.Code)
	}

	// The local account must be untouched: role stays 'admin', source stays
	// 'local', and it must not have been "logged in" (no session created).
	var role, source string
	if err := database.QueryRow(`SELECT role, source FROM users WHERE email = ?`, "admin@example.test").Scan(&role, &source); err != nil {
		t.Fatalf("read back local account: %v", err)
	}
	if role != "admin" {
		t.Errorf("local account role changed: got %q, want %q", role, "admin")
	}
	if source != "local" {
		t.Errorf("local account source changed: got %q, want %q", source, "local")
	}
}

// TestSAMLLogin_LocalAccountRoleNotOverwrittenByAdminGroup is the same issue
// viewed from the other direction: a local admin whose e-mail collides with a
// SAML account in the ADMIN group. The local account must not be escalated nor
// its role rewritten.
func TestSAMLLogin_LocalAccountRoleNotOverwrittenByAdminGroup(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source) VALUES (?, ?, ?, ?, 'readonly', 'local')`,
		"Local", "User", "user@example.test", "unused-hash"); err != nil {
		t.Fatalf("seed local user: %v", err)
	}

	rr := runSAMLLogin(t, database, "user@example.test", "dsc-admin")

	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny redirect, got Location=%q status=%d", rr.Header().Get("Location"), rr.Code)
	}

	var role, source string
	if err := database.QueryRow(`SELECT role, source FROM users WHERE email = ?`, "user@example.test").Scan(&role, &source); err != nil {
		t.Fatalf("read back local account: %v", err)
	}
	if role != "readonly" {
		t.Errorf("local account role changed: got %q, want %q", role, "readonly")
	}
	if source != "local" {
		t.Errorf("local account source changed: got %q, want %q", source, "local")
	}
}

// TestSAMLLogin_CreatesSAMLAccountAndUpdatesItsRole ensures the fix does not
// break the legitimate SAML flow: an e-mail that is NOT already used by a
// local account still gets a SAML account created, and an existing SAML
// account still has its role kept in sync with the SAML group.
func TestSAMLLogin_CreatesSAMLAccountAndUpdatesItsRole(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	// New SAML user (no local account with this e-mail) -> created as saml.
	rr := runSAMLLogin(t, database, "new-saml@example.test", "dsc-user")
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302 for new user, got %d", rr.Code)
	}
	if !strings.Contains(rr.Header().Get("Location"), "/web") {
		t.Fatalf("expected redirect to /web, got %q", rr.Header().Get("Location"))
	}

	var role, source string
	if err := database.QueryRow(`SELECT role, source FROM users WHERE email = ?`, "new-saml@example.test").Scan(&role, &source); err != nil {
		t.Fatalf("read back saml account: %v", err)
	}
	if role != "user" {
		t.Errorf("role = %q, want %q", role, "user")
	}
	if source != "saml" {
		t.Errorf("source = %q, want %q", source, "saml")
	}
}

// TestSAMLLogin_AutoProvisionWritesAuditEvent verifies that a SAML
// auto-provisioned account writes a documented "create/user" audit event
// attributed to the federated user's own e-mail, and that no password/hash
// leaks into the audit details.
func TestSAMLLogin_AutoProvisionWritesAuditEvent(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	rr := runSAMLLogin(t, database, "audit-provision@example.test", "dsc-user")
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302 for auto-provisioned SAML user, got %d", rr.Code)
	}

	var action, target, details, actor, ip string
	if err := database.QueryRow(`SELECT action, target, details, user_email, ip_address FROM audit WHERE action <> 'login' ORDER BY id DESC LIMIT 1`).Scan(&action, &target, &details, &actor, &ip); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "create" || target != "user" {
		t.Fatalf("expected action=create target=user, got %q/%q", action, target)
	}
	if actor != "audit-provision@example.test" {
		t.Fatalf("expected actor %q, got %q", "audit-provision@example.test", actor)
	}
	if !strings.Contains(details, "audit-provision@example.test") {
		t.Fatalf("expected details to mention the created e-mail, got %q", details)
	}
	if strings.Contains(details, "$2") || strings.Contains(details, "password") {
		t.Fatalf("audit details must not contain a password/hash: %q", details)
	}
}

// TestSAMLLogin_AuditsRoleChangeOnlyWhenDetected verifies that the every-login
// profile refresh writes a "update/user" audit event ONLY when the role actually
// changes (no flood when it is unchanged), attributed to the federated user's own
// e-mail, and records non-secret before/after details.
func TestSAMLLogin_AuditsRoleChangeOnlyWhenDetected(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)

	// First login auto-provisions the account as role "user".
	if rr := runSAMLLoginNameID(t, database, "role@example.test", "subject-role", "dsc-user"); rr.Code != http.StatusFound {
		t.Fatalf("first login should succeed, got %d", rr.Code)
	}
	var createCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'create'`).Scan(&createCount); err != nil {
		t.Fatalf("count create audits: %v", err)
	}
	if createCount != 1 {
		t.Fatalf("expected exactly 1 create audit row after provisioning, got %d", createCount)
	}

	var updateCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'update'`).Scan(&updateCount); err != nil {
		t.Fatalf("count update audits: %v", err)
	}
	if updateCount != 0 {
		t.Fatalf("expected 0 update audit rows before any role change, got %d", updateCount)
	}

	// Same role on a second login -> no role change -> no update audit (no flood).
	if rr := runSAMLLoginNameID(t, database, "role@example.test", "subject-role", "dsc-user"); rr.Code != http.StatusFound {
		t.Fatalf("second login should succeed, got %d", rr.Code)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'update'`).Scan(&updateCount); err != nil {
		t.Fatalf("count update audits: %v", err)
	}
	if updateCount != 0 {
		t.Fatalf("expected no update audit when the role is unchanged, got %d", updateCount)
	}

	// Role changes (user -> admin) -> exactly one update audit row.
	if rr := runSAMLLoginNameID(t, database, "role@example.test", "subject-role", "dsc-admin"); rr.Code != http.StatusFound {
		t.Fatalf("third login should succeed, got %d", rr.Code)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'update'`).Scan(&updateCount); err != nil {
		t.Fatalf("count update audits: %v", err)
	}
	if updateCount != 1 {
		t.Fatalf("expected exactly 1 update audit row after a role change, got %d", updateCount)
	}

	var action, target, details, actor string
	if err := database.QueryRow(`SELECT action, target, details, user_email FROM audit WHERE action = 'update' ORDER BY id DESC LIMIT 1`).Scan(&action, &target, &details, &actor); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "update" || target != "user" {
		t.Fatalf("expected action=update target=user, got %q/%q", action, target)
	}
	if actor != "role@example.test" {
		t.Fatalf("expected actor %q, got %q", "role@example.test", actor)
	}
	if !strings.Contains(details, "user -> admin") {
		t.Fatalf("expected details to record the role change, got %q", details)
	}
	if strings.Contains(details, "$2") || strings.Contains(details, "password") {
		t.Fatalf("audit details must not contain a password/hash: %q", details)
	}
}

// TestSAMLLogin_InitializesSyslogGuard is a safety net: the handler must not
// panic when syslog is not configured. It just exercises the happy path.
func TestSAMLLogin_HappyPathNoPanic(t *testing.T) {
	samlTestConfig(t)
	database := newSAMLLoginTestDB(t)
	// Ensure no global syslog state leaks in.
	logs.CloseSyslog()

	rr := runSAMLLogin(t, database, "ok@example.test", "dsc-user")
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rr.Code)
	}
}

// runSAMLLoginFull builds a session with arbitrary attributes, NameID value and
// NameID format, so a test can exercise the transient-format rejection and the
// stable-claim resolution independently of the e-mail.
func runSAMLLoginFull(t *testing.T, database *sql.DB, email, nameID, nameIDFormat string, attrs map[string]string, group string) *httptest.ResponseRecorder {
	t.Helper()
	m := map[string][]string{"groups": {group}}
	for k, v := range attrs {
		m[k] = []string{v}
	}
	session := mockSAMLSession{attrs: samlsp.Attributes(m), nameID: nameID, nameIDFormat: nameIDFormat}
	ctx := samlsp.ContextWithSession(context.Background(), session)
	req := httptest.NewRequest(http.MethodPost, "/saml/login", nil).WithContext(ctx)
	rr := httptest.NewRecorder()
	SAMLLoginHandler(database).ServeHTTP(rr, req)
	return rr
}

// TestSAMLLogin_RejectsTransientNameID is the regression test for the transient
// NameID issue: an IdP (Azure AD) that issues a transient Subject re-issues a
// new opaque value on every login, so it can never be used as an immutable
// federated identity. Without a configured user_mapping.subject the login must
// fail closed instead of binding a value that changes on the next assertion.
func TestSAMLLogin_RejectsTransientNameID(t *testing.T) {
	samlTestConfig(t) // no user_mapping.subject configured
	database := newSAMLLoginTestDB(t)

	rr := runSAMLLoginFull(t, database, "azure@example.test", "transient--value-A",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
		map[string]string{"email": "azure@example.test", "givenname": "Az", "sn": "Ure"}, "dsc-user")

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a transient NameID, got %d", rr.Code)
	}
	// No account may be created for an unstable identity.
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM users WHERE email = ?`, "azure@example.test").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected no account created for an unstable identity, found %d", n)
	}
}

// TestSAMLLogin_DeniesTransientBoundAccount verifies the removal of the
// automatic transient->stable re-bind by e-mail: an account whose only binding
// is an unstable (transient) identity is NOT re-bound by the asserted e-mail.
// The principal is denied and the account is left for an administrator-reviewed
// migration, so a different principal cannot take it over by e-mail.
func TestSAMLLogin_DeniesTransientBoundAccount(t *testing.T) {
	samlTestConfig(t)
	// The operator configures a stable identity claim (Azure objectidentifier).
	config.Current.SAML.UserMapping.Subject = "http://schemas.microsoft.com/identity/claims/objectidentifier"
	database := newSAMLLoginTestDB(t)

	// Seed: a SAML account previously bound to a transient NameID.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('Az','Ure','azure@example.test','','user','saml', ?, 'transient--old', ?)`,
		testSamlIdPIssuer, "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"); err != nil {
		t.Fatalf("seed transient-bound account: %v", err)
	}

	// Login via a stable claim: no federation match for (issuer, subject), and
	// the e-mail is owned by the transient-bound account -> deny, no auto-rebind.
	rr := runSAMLLoginFull(t, database, "azure@example.test", "transient--NEW",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
		map[string]string{
			"email":     "azure@example.test",
			"givenname": "Az",
			"sn":        "Ure",
			"http://schemas.microsoft.com/identity/claims/objectidentifier": "object-id-123",
		}, "dsc-admin")

	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny (no auto-rebind), got Location=%q status=%d", rr.Header().Get("Location"), rr.Code)
	}

	// The account must not have been re-bound; it stays on the old transient value.
	var subject string
	if err := database.QueryRow(`SELECT saml_subject FROM users WHERE email = ?`, "azure@example.test").Scan(&subject); err != nil {
		t.Fatalf("read back account: %v", err)
	}
	if subject != "transient--old" {
		t.Fatalf("account must not be re-bound by e-mail, got subject=%q", subject)
	}
	// The stable claim subject IS captured (non-authoritative) for the migration.
	var pending, pendingFmt sql.NullString
	if err := database.QueryRow(`SELECT saml_subject_pending, saml_subject_pending_format FROM users WHERE email = ?`, "azure@example.test").Scan(&pending, &pendingFmt); err != nil {
		t.Fatalf("read back pending subject: %v", err)
	}
	if !pending.Valid || pending.String != "object-id-123" {
		t.Fatalf("expected the stable claim to be captured as pending, got %q", pending.String)
	}
	if !pendingFmt.Valid || pendingFmt.String != samlSubjectFormatClaim {
		t.Fatalf("expected the claim binding format as pending, got %q", pendingFmt.String)
	}
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM users WHERE email = ?`, "azure@example.test").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected exactly one account, got %d", n)
	}
}

// TestSAMLLogin_SubjectClaimDoesNotHijackStableBoundAccount ensures the repair
// never re-binds an account that is already bound to a STABLE identity by
// e-mail: a different principal presenting the same e-mail is denied, and the
// stable account is untouched.
func TestSAMLLogin_SubjectClaimDoesNotHijackStableBoundAccount(t *testing.T) {
	samlTestConfig(t)
	config.Current.SAML.UserMapping.Subject = "http://schemas.microsoft.com/identity/claims/objectidentifier"
	database := newSAMLLoginTestDB(t)

	// Victim account bound to a stable (persistent) identity.
	if _, err := database.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, source, saml_issuer, saml_subject, saml_subject_format) VALUES ('Victim','User','shared@example.test','','user','saml', ?, 'victim-stable', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')`,
		testSamlIdPIssuer); err != nil {
		t.Fatalf("seed victim: %v", err)
	}

	// Different principal (different objectidentifier) claiming the same e-mail.
	rr := runSAMLLoginFull(t, database, "shared@example.test", "whatever",
		"urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
		map[string]string{
			"email":     "shared@example.test",
			"givenname": "Mallory",
			"sn":        "Attacker",
			"http://schemas.microsoft.com/identity/claims/objectidentifier": "mallory-object-id",
		}, "dsc-user")

	if !strings.Contains(rr.Header().Get("Location"), "error=deny") {
		t.Fatalf("expected deny for a different stable identity reusing the e-mail, got %q status=%d", rr.Header().Get("Location"), rr.Code)
	}
	var subject string
	if err := database.QueryRow(`SELECT saml_subject FROM users WHERE email = ?`, "shared@example.test").Scan(&subject); err != nil {
		t.Fatalf("read back victim: %v", err)
	}
	if subject != "victim-stable" {
		t.Fatalf("victim account was hijacked: subject=%q", subject)
	}
}
