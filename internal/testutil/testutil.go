// Package testutil provides shared test helpers used across the internal/dsc,
// internal/api and internal/web package tests. It is imported only from _test.go
// files, so it never contributes to the production build.
package testutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	_ "modernc.org/sqlite"
)

var memdbSeq uint64

// UniqueMemoryDSN returns a unique in-memory SQLite DSN so each test database is
// isolated from the others.
func UniqueMemoryDSN(t *testing.T) string {
	t.Helper()
	n := atomic.AddUint64(&memdbSeq, 1)
	return fmt.Sprintf("file:memdb_%d?mode=memory&cache=shared", n)
}

// SetupAgentsDB creates an in-memory SQLite DB with the agents table (and the
// agent_configurations table referenced by the foreign key).
func SetupAgentsDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	_, err = database.Exec(`CREATE TABLE agents (
		agent_id TEXT PRIMARY KEY,
		internal_dsc_id TEXT,
		node_name TEXT,
		lcm_version TEXT,
		registration_type TEXT,
		certificate_thumbprint TEXT,
		certificate_subject TEXT,
		certificate_issuer TEXT,
		certificate_notbefore TEXT,
		certificate_notafter TEXT,
		certificate_public_key TEXT,
		certificate_key_algorithm TEXT,
		registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_communication TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		has_error_last_report BOOLEAN DEFAULT 0,
		needs_recompile INTEGER DEFAULT 0,
		force_cert_rotation INTEGER DEFAULT 0,
		deleted_at TIMESTAMP NULL,
		deleted_by TEXT NULL,
		state TEXT,
		config_apply_state TEXT NOT NULL DEFAULT 'unknown',
		config_apply_checked_at TIMESTAMP NULL,
		reboot_pending INTEGER DEFAULT 0,
		reboot_pending_since TIMESTAMP NULL,
		reboot_requested_by TEXT NULL,
		reboot_loop INTEGER DEFAULT 0,
		reboot_request_count INTEGER DEFAULT 0,
		persistent INTEGER DEFAULT 0,
		reregistration_window_until TIMESTAMP NULL,
		maintenance INTEGER DEFAULT 0,
		maintenance_reason TEXT NULL,
		maintenance_since TIMESTAMP NULL,
		effective_group_id INTEGER NULL,
		quarantined INTEGER NOT NULL DEFAULT 0
	)`)
	if err != nil {
		t.Fatalf("create agents table: %v", err)
	}
	return database
}

// SetupMigratedDB opens an in-memory SQLite database with the full production
// schema applied via the migration runner (the single source of truth). It is
// opened the way the server opens it (file, foreign keys on, WAL, immediate
// transactions). Used by tests that need the complete schema (all tables/columns) rather than a
// hand-built subset.
func SetupMigratedDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := store.OpenDB(&config.DBConfig{Driver: "sqlite", Database: filepath.Join(t.TempDir(), "test.db")})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := store.Migrate(database, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return database
}

// InjectShared installs `database` as the shared DB and sets the app config
// used by the production handlers, restoring both on test teardown.
func InjectShared(t *testing.T, database *sql.DB, enableCertValidation bool) {
	t.Helper()
	oldShared := store.Shared()
	oldAppConfig := config.Current
	t.Cleanup(func() {
		// A recompile may still be running on a background goroutine (spawned by a
		// register / tag handler); await it before restoring the shared config so
		// the teardown does not race that goroutine's config read.
		service.WaitForCompiles(10 * time.Second)
		store.SetShared(oldShared)
		config.Current = oldAppConfig
	})
	store.SetShared(database)
	config.Current = &config.AppConfig{
		DSCPullServer: config.HTTPConfig{EnableClientCertValidation: config.Ptr(enableCertValidation)},
	}
}

// GenDSCClientCert generates a self-signed certificate representing the client
// certificate a DSC node presents during the TLS handshake.
func GenDSCClientCert(t *testing.T) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "https://dsc-console.example.com:8484/PSDSCPullServer.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// MustExec runs a SQL statement (for seeding) and fails the test on error.
func MustExec(t *testing.T, db *sql.DB, query string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

// SeedPersistentAgent inserts a persistent (or ephemeral) agent row used by the
// re-registration policy tests.
func SeedPersistentAgent(t *testing.T, database *sql.DB, agentID, nodeName, thumbprint, state string, persistent bool, windowUntil interface{}) {
	t.Helper()
	persist := 0
	if persistent {
		persist = 1
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, persistent, reregistration_window_until, deleted_at) VALUES (?, ?, ?, ?, ?, ?, NULL)`,
		agentID, nodeName, thumbprint, state, persist, windowUntil); err != nil {
		t.Fatalf("seed agent %s: %v", agentID, err)
	}
}

// SetupReregDB creates an in-memory SQLite DB with the schema used by the
// re-registration policy tests and injects it as the shared DB with a minimal
// app config.
func SetupReregDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	// UniqueMemoryDSN returns a :memory: DB in shared cache (cache=shared):
	// all pool connections see the same schema and data.
	t.Cleanup(func() {
		database.Close()
		store.SetShared(nil)
	})

	for _, stmt := range []string{
		`CREATE TABLE agents (
			agent_id TEXT PRIMARY KEY,
			internal_dsc_id TEXT,
			node_name TEXT,
			lcm_version TEXT,
			registration_type TEXT,
			certificate_thumbprint TEXT,
			certificate_subject TEXT,
			certificate_issuer TEXT,
			certificate_notbefore TEXT,
			certificate_notafter TEXT,
			certificate_public_key TEXT,
			certificate_key_algorithm TEXT,
			registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_communication TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			has_error_last_report BOOLEAN DEFAULT 0,
			needs_recompile INTEGER DEFAULT 0,
			force_cert_rotation INTEGER DEFAULT 0,
			deleted_at TIMESTAMP NULL,
			deleted_by TEXT NULL,
			state TEXT,
			config_apply_state TEXT NOT NULL DEFAULT 'unknown',
			config_apply_checked_at TIMESTAMP NULL,
			reboot_pending INTEGER DEFAULT 0,
			reboot_pending_since TIMESTAMP NULL,
			reboot_requested_by TEXT NULL,
			reboot_loop INTEGER DEFAULT 0,
			reboot_request_count INTEGER DEFAULT 0,
			persistent INTEGER DEFAULT 0,
			reregistration_window_until TIMESTAMP NULL,
			maintenance INTEGER DEFAULT 0,
			maintenance_reason TEXT NULL,
			maintenance_since TIMESTAMP NULL,
			effective_group_id INTEGER NULL,
			quarantined INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE agent_configurations (
			agent_id TEXT,
			configuration_name TEXT,
			PRIMARY KEY (agent_id, configuration_name)
		)`,
		`CREATE TABLE dsc_settings (
			id INTEGER PRIMARY KEY,
			certificate_rotation_enabled INTEGER DEFAULT 0,
			certificate_renewal_days INTEGER DEFAULT 30,
			legacy_imported INTEGER DEFAULT 0,
			reregistration_mode TEXT DEFAULT 'deny',
			ephemeral_reregistration_mode TEXT DEFAULT 'approval',
			default_persistent INTEGER DEFAULT 1,
			persistent_name_regex TEXT NULL,
			non_persistent_name_regex TEXT NULL,
			drift_enabled INTEGER NULL,
			drift_detection_interval_mins INTEGER NULL,
			drift_transition_threshold INTEGER NULL,
			drift_period_hours INTEGER NULL,
			drift_alert_repeat_minutes INTEGER NULL,
			drift_max_resources_per_report INTEGER NULL,
			registration_validation_mode TEXT NOT NULL DEFAULT 'strict',
			group_deployment_enabled INTEGER NOT NULL DEFAULT 0,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_email TEXT,
			action TEXT,
			target TEXT,
			details TEXT,
			before_value TEXT,
			after_value TEXT,
			ip_address TEXT,
			created_at TIMESTAMP
		)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}
	if _, err := database.Exec(`INSERT OR IGNORE INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, legacy_imported, reregistration_mode, ephemeral_reregistration_mode, registration_validation_mode) VALUES (1, 0, 30, 1, 'deny', 'allow', 'lax')`); err != nil {
		t.Fatalf("seed dsc_settings: %v", err)
	}

	old := config.Current
	config.Current = &config.AppConfig{
		Database:      config.DBConfig{Driver: "sqlite"},
		DSCPullServer: config.HTTPConfig{RegistrationKey: "test-registration-key", EnableClientCertValidation: config.Ptr(false)},
		WebUI:         config.HTTPConfig{TrustedProxies: []string{}},
	}
	t.Cleanup(func() {
		// The register handler may leave an async recompile goroutine reading the
		// shared config; await it before restoring so teardown is deterministic.
		service.WaitForCompiles(10 * time.Second)
		config.Current = old
	})
	store.SetShared(database)
	return database
}

// SetupReregServerDB opens the production database (see SetupMigratedDB) with the
// settings used by the re-registration policy tests, and injects it as the shared
// DB with a minimal app config.
func SetupReregServerDB(t *testing.T) *sql.DB {
	t.Helper()
	database := SetupMigratedDB(t)
	injectReregServer(t, database, "sqlite")
	return database
}

// injectReregServer writes the settings of SetupReregServerDB in a migrated database, and
// injects it as the shared DB with a minimal app config.
func injectReregServer(t *testing.T, database *sql.DB, driver string) {
	t.Helper()
	t.Cleanup(func() { store.SetShared(nil) })
	if _, err := database.Exec(`UPDATE dsc_settings SET certificate_rotation_enabled = 0, certificate_renewal_days = 30, legacy_imported = 1, reregistration_mode = 'deny', ephemeral_reregistration_mode = 'allow', registration_validation_mode = 'lax', quarantine_enabled = 0 WHERE id = 1`); err != nil {
		t.Fatalf("seed dsc_settings: %v", err)
	}

	old := config.Current
	config.Current = &config.AppConfig{
		Database:      config.DBConfig{Driver: driver},
		DSCPullServer: config.HTTPConfig{RegistrationKey: "test-registration-key", EnableClientCertValidation: config.Ptr(false)},
		WebUI:         config.HTTPConfig{TrustedProxies: []string{}},
	}
	t.Cleanup(func() {
		// The register handler may leave an async recompile goroutine reading the
		// shared config; await it before restoring so teardown is deterministic.
		service.WaitForCompiles(10 * time.Second)
		config.Current = old
	})
	store.SetShared(database)
}

// SeedMembershipForTagTest creates the membership/group tables used by the tag
// and ring (deployment group) tests and enables the quarantine switch.
func SeedMembershipForTagTest(t *testing.T, database *sql.DB) {
	t.Helper()
	for _, s := range []string{
		`CREATE TABLE agent_group_assignments (
			agent_id TEXT NOT NULL,
			group_id INTEGER,
			reason TEXT,
			forced_by TEXT,
			forced_at TIMESTAMP
		)`,
		`CREATE TABLE deployment_groups (
			id INTEGER PRIMARY KEY,
			name TEXT,
			position INTEGER
		)`,
		`CREATE TABLE group_rules (
			id INTEGER PRIMARY KEY,
			group_id INTEGER,
			match_on TEXT,
			name_pattern TEXT,
			tag_key TEXT,
			tag_value TEXT,
			priority INTEGER,
			enabled INTEGER
		)`,
	} {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	// F2 — quarantine switch ON (see comment above).
	MustExec(t, database, `CREATE TABLE IF NOT EXISTS dsc_settings (id INTEGER PRIMARY KEY, quarantine_enabled INTEGER NOT NULL DEFAULT 1)`)
	MustExec(t, database, `INSERT INTO dsc_settings (id, quarantine_enabled) VALUES (1, 1) ON CONFLICT(id) DO UPDATE SET quarantine_enabled = 1`)
	if _, err := database.Exec(`INSERT INTO deployment_groups (id, name, position) VALUES (1, 'RingA', 1)`); err != nil {
		t.Fatalf("seed deployment group: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO group_rules (group_id, match_on, tag_key, tag_value, priority, enabled) VALUES (1, 'tag', 'environment', 'prod', 1, 1)`); err != nil {
		t.Fatalf("seed group rule: %v", err)
	}
}

// CountAuditAction returns the number of audit rows with the given action.
func CountAuditAction(t *testing.T, database *sql.DB, action string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatalf("count audit %s: %v", action, err)
	}
	return n
}

// CountAuditRows returns the number of audit rows with the given action.
func CountAuditRows(t *testing.T, database *sql.DB, action string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatalf("count audit for %s: %v", action, err)
	}
	return n
}

// SetEphemeralReregMode forces the mode of the ephemeral node re-registration
// policy (agents.persistent=0).
func SetEphemeralReregMode(t *testing.T, database *sql.DB, mode string) {
	t.Helper()
	if _, err := database.Exec(`UPDATE dsc_settings SET ephemeral_reregistration_mode = ? WHERE id = 1`, mode); err != nil {
		t.Fatalf("set ephemeral_reregistration_mode=%s: %v", mode, err)
	}
}

// SetupIdentityAuditDB creates an in-memory SQLite DB with the agents and audit
// tables used by the identity-audit tests.
func SetupIdentityAuditDB(t *testing.T) *sql.DB {
	t.Helper()
	database := SetupAgentsDB(t)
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
		t.Fatalf("create audit table: %v", err)
	}
	oldAppConfig := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	t.Cleanup(func() { config.Current = oldAppConfig })
	return database
}

// SetupDscSettingsDB creates the dsc_settings table and seeds the single row.
func SetupDscSettingsDB(database *sql.DB, enabled bool) error {
	if _, err := database.Exec(`CREATE TABLE dsc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		certificate_rotation_enabled INTEGER NOT NULL DEFAULT 0,
		certificate_renewal_days INTEGER NOT NULL DEFAULT 30,
		legacy_imported INTEGER NOT NULL DEFAULT 0,
		reregistration_mode TEXT NOT NULL DEFAULT 'deny',
		ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'approval',
		default_persistent INTEGER NOT NULL DEFAULT 1,
		persistent_name_regex TEXT NULL,
		non_persistent_name_regex TEXT NULL,
		drift_enabled INTEGER NULL,
		drift_detection_interval_mins INTEGER NULL,
		drift_transition_threshold INTEGER NULL,
		drift_period_hours INTEGER NULL,
		drift_alert_repeat_minutes INTEGER NULL,
		drift_max_resources_per_report INTEGER NULL,
		registration_validation_mode TEXT NOT NULL DEFAULT 'strict',
		group_deployment_enabled INTEGER NOT NULL DEFAULT 0,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return err
	}
	en := 0
	if enabled {
		en = 1
	}
	_, err := database.Exec(`INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, legacy_imported) VALUES (1, ?, 30, 1)`, en)
	return err
}

// ForceFlag returns the force_cert_rotation flag for an agent.
func ForceFlag(t *testing.T, db *sql.DB, agentID string) int {
	t.Helper()
	var force int
	if err := db.QueryRow(`SELECT force_cert_rotation FROM agents WHERE agent_id = ?`, agentID).Scan(&force); err != nil {
		t.Fatalf("read force_cert_rotation: %v", err)
	}
	return force
}

// CreateAuthTables creates the users and user_api_tokens tables required by auth.IsAdmin.
func CreateAuthTables(t *testing.T, dbConn *sql.DB) {
	t.Helper()
	if _, err := dbConn.Exec(`CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		first_name TEXT NOT NULL,
		last_name TEXT NOT NULL,
		email TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_logon_date TIMESTAMP,
		role TEXT DEFAULT 'user',
		source TEXT DEFAULT 'local',
		must_change_password INTEGER NOT NULL DEFAULT 0,
		password_changed_at TIMESTAMP)`); err != nil {
		t.Fatalf("create users table: %v", err)
	}
	if _, err := dbConn.Exec(`CREATE TABLE IF NOT EXISTS user_api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token_sha256 TEXT NULL,
		label TEXT,
		is_active BOOLEAN DEFAULT 1,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		revoked_at TIMESTAMP,
		expires_at TIMESTAMP,
		last_used_at TIMESTAMP)`); err != nil {
		t.Fatalf("create user_api_tokens table: %v", err)
	}
	for _, ddl := range AuthenticationDDL {
		if _, err := dbConn.Exec(ddl); err != nil {
			t.Fatalf("create the authentication tables: %v", err)
		}
	}
}

// AuthenticationDDL is authentication_settings with its defaults, and password_history
// (migrations 0013 and 0014), for tests that build their own schema.
var AuthenticationDDL = []string{
	`CREATE TABLE IF NOT EXISTS authentication_settings (
		id INTEGER NOT NULL PRIMARY KEY,
		password_min_length INTEGER NOT NULL DEFAULT 12,
		password_require_upper INTEGER NOT NULL DEFAULT 0,
		password_require_lower INTEGER NOT NULL DEFAULT 0,
		password_require_digit INTEGER NOT NULL DEFAULT 0,
		password_require_special INTEGER NOT NULL DEFAULT 0,
		password_refuse_personal INTEGER NOT NULL DEFAULT 1,
		password_history INTEGER NOT NULL DEFAULT 0,
		password_max_age_days INTEGER NOT NULL DEFAULT 0,
		password_change_at_first_sign_in INTEGER NOT NULL DEFAULT 1,
		login_max_attempts INTEGER NOT NULL DEFAULT 5,
		login_max_attempts_per_address INTEGER NOT NULL DEFAULT 20,
		login_window_minutes INTEGER NOT NULL DEFAULT 15,
		api_token_max_days INTEGER NOT NULL DEFAULT 365)`,
	`INSERT INTO authentication_settings (id) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM authentication_settings)`,
	`CREATE TABLE IF NOT EXISTS password_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		password_hash TEXT NOT NULL,
		replaced_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
}

// UserSessionsDDL is the user_sessions table (migration 0004) for tests that build
// their own schema.
const UserSessionsDDL = `CREATE TABLE IF NOT EXISTS user_sessions (
	id TEXT NOT NULL PRIMARY KEY,
	user_id INTEGER NOT NULL,
	created_at TIMESTAMP NOT NULL,
	expires_at TIMESTAMP NOT NULL)`

// OpenUserSession records a console session for the account and returns its id, to
// be placed in the "sid" claim of a token.
func OpenUserSession(t *testing.T, dbConn *sql.DB, email string) string {
	t.Helper()
	var userID int64
	if err := dbConn.QueryRow(`SELECT id FROM users WHERE email = ?`, email).Scan(&userID); err != nil {
		t.Fatalf("find user %s: %v", email, err)
	}
	id, err := store.CreateUserSession(dbConn, userID, "", time.Now().Add(12*time.Hour))
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	return id
}

// SeedAPIToken creates a user with the given role and associates an active API
// token; returns the plaintext token to place in the Authorization header.
func SeedAPIToken(t *testing.T, dbConn *sql.DB, role string) string {
	t.Helper()
	CreateAuthTables(t, dbConn)
	res, err := dbConn.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role) VALUES (?, ?, ?, ?, ?)`,
		"Test", "User", "test@"+role+".local", "x", role)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	userId, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	token, err := store.GenerateAPIToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	if err := store.StoreAPIToken(dbConn, userId, token, "test", store.APITokenEnd(365)); err != nil {
		t.Fatalf("store token: %v", err)
	}
	return token
}

// SignDSCBody computes the DSC registration MAC header used by NewRegisterRequest.
func signDSCBody(t *testing.T, body []byte, xmsDate, key string) string {
	t.Helper()
	h := sha256.Sum256(body)
	bodyHashB64 := base64.StdEncoding.EncodeToString(h[:])
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(bodyHashB64 + "\n" + xmsDate))
	return "Shared " + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// NewRegisterRequest builds a signed DSC registration HTTP request.
func NewRegisterRequest(t *testing.T, agentID string, body []byte, registrationKey string) *http.Request {
	t.Helper()
	xmsDate := "2025-01-01T00:00:00Z"
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes", bytes.NewReader(body))
	req.SetPathValue("node", agentID)
	req.Header.Set("x-ms-date", xmsDate)
	req.Header.Set("Authorization", signDSCBody(t, body, xmsDate, registrationKey))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// ReregPayload builds a DSC re-registration body for the given node name and
// certificate thumbprint.
func ReregPayload(nodeName, thumbprint string) []byte {
	payload := map[string]interface{}{
		"AgentInformation": map[string]interface{}{
			"NodeName":   nodeName,
			"LCMVersion": "1.0",
		},
		"RegistrationInformation": map[string]interface{}{
			"RegistrationMessageType": "Renewal",
			"CertificateInformation": map[string]interface{}{
				"Thumbprint": thumbprint,
				"Subject":    "subject",
				"Issuer":     "issuer",
				"NotBefore":  "2026-01-01",
				"NotAfter":   "2031-01-01",
			},
		},
	}
	b, _ := json.Marshal(payload)
	return b
}
