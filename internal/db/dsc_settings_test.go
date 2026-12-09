package db

import (
	"database/sql"
	"regexp"
	"testing"

	_ "modernc.org/sqlite"
)

func TestDscSettingsSaveAndGet(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`CREATE TABLE dsc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		certificate_rotation_enabled INTEGER NOT NULL DEFAULT 0,
		certificate_renewal_days INTEGER NOT NULL DEFAULT 30,
		legacy_imported INTEGER NOT NULL DEFAULT 0,
		reregistration_mode TEXT NOT NULL DEFAULT 'deny',
		ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'allow',
		default_persistent INTEGER NOT NULL DEFAULT 1,
		persistent_name_regex TEXT NULL,
		non_persistent_name_regex TEXT NULL,
		drift_enabled INTEGER NULL,
		drift_detection_interval_mins INTEGER NULL,
		drift_transition_threshold INTEGER NULL,
		drift_period_hours INTEGER NULL,
		drift_alert_repeat_minutes INTEGER NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}

	// Default values.
	settings, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if settings.CertificateRotationEnabled || settings.CertificateRenewalDays != 30 {
		t.Fatalf("unexpected defaults: %+v", settings)
	}

	// Initialization: applies the default renewal window.
	settings, err = InitializeDscSettings(database, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if settings.CertificateRenewalDays != 30 || !settings.LegacyImported {
		t.Fatalf("unexpected initialized settings: %+v", settings)
	}

	// Write a non-default configuration.
	settings.CertificateRotationEnabled = true
	settings.CertificateRenewalDays = 7
	if err := SaveDscSettings(database, "sqlite", settings); err != nil {
		t.Fatal(err)
	}
	got, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CertificateRotationEnabled || got.CertificateRenewalDays != 7 {
		t.Fatalf("settings were not persisted: %+v", got)
	}
}

// TestDscSettingsPersistentNameRegex verifies the round-trip (Get/Save) of the
// "persistent" name rule (#2): nil (no rule) → value → nil.
func TestDscSettingsPersistentNameRegex(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`CREATE TABLE dsc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		certificate_rotation_enabled INTEGER NOT NULL DEFAULT 0,
		certificate_renewal_days INTEGER NOT NULL DEFAULT 30,
		legacy_imported INTEGER NOT NULL DEFAULT 0,
		reregistration_mode TEXT NOT NULL DEFAULT 'deny',
		ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'allow',
		default_persistent INTEGER NOT NULL DEFAULT 1,
		persistent_name_regex TEXT NULL,
		non_persistent_name_regex TEXT NULL,
		drift_enabled INTEGER NULL,
		drift_detection_interval_mins INTEGER NULL,
		drift_transition_threshold INTEGER NULL,
		drift_period_hours INTEGER NULL,
		drift_alert_repeat_minutes INTEGER NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}

	settings, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if settings.PersistentNameRegex != nil {
		t.Fatalf("expected nil PersistentNameRegex by default, got %v", *settings.PersistentNameRegex)
	}

	// Set a rule.
	rule := `^prod-`
	settings.PersistentNameRegex = &rule
	if err := SaveDscSettings(database, "sqlite", settings); err != nil {
		t.Fatal(err)
	}
	got, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if got.PersistentNameRegex == nil || *got.PersistentNameRegex != rule {
		t.Fatalf("expected regex %q round-trip, got %v", rule, got.PersistentNameRegex)
	}

	// Clear (nil): the rule is disabled.
	settings.PersistentNameRegex = nil
	if err := SaveDscSettings(database, "sqlite", settings); err != nil {
		t.Fatal(err)
	}
	got2, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if got2.PersistentNameRegex != nil {
		t.Fatalf("expected nil PersistentNameRegex after clear, got %v", *got2.PersistentNameRegex)
	}
}

// TestDscSettingsNonPersistentNameRegex verifies the round-trip (Get/Save) of the
// "non-persistent" name rule (#2): nil (no rule) → value → nil.
func TestDscSettingsNonPersistentNameRegex(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`CREATE TABLE dsc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		certificate_rotation_enabled INTEGER NOT NULL DEFAULT 0,
		certificate_renewal_days INTEGER NOT NULL DEFAULT 30,
		legacy_imported INTEGER NOT NULL DEFAULT 0,
		reregistration_mode TEXT NOT NULL DEFAULT 'deny',
		ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'allow',
		default_persistent INTEGER NOT NULL DEFAULT 1,
		persistent_name_regex TEXT NULL,
		non_persistent_name_regex TEXT NULL,
		drift_enabled INTEGER NULL,
		drift_detection_interval_mins INTEGER NULL,
		drift_transition_threshold INTEGER NULL,
		drift_period_hours INTEGER NULL,
		drift_alert_repeat_minutes INTEGER NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}

	settings, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if settings.NonPersistentNameRegex != nil {
		t.Fatalf("expected nil NonPersistentNameRegex by default, got %v", *settings.NonPersistentNameRegex)
	}

	// Set a rule.
	rule := `^(dev|test)-`
	settings.NonPersistentNameRegex = &rule
	if err := SaveDscSettings(database, "sqlite", settings); err != nil {
		t.Fatal(err)
	}
	got, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if got.NonPersistentNameRegex == nil || *got.NonPersistentNameRegex != rule {
		t.Fatalf("expected regex %q round-trip, got %v", rule, got.NonPersistentNameRegex)
	}

	// Clear (nil): the rule is disabled.
	settings.NonPersistentNameRegex = nil
	if err := SaveDscSettings(database, "sqlite", settings); err != nil {
		t.Fatal(err)
	}
	got2, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if got2.NonPersistentNameRegex != nil {
		t.Fatalf("expected nil NonPersistentNameRegex after clear, got %v", *got2.NonPersistentNameRegex)
	}
}

// TestApplyPersistentNameRule verifies that the name rule marks non-persistent
// nodes whose name matches as persistent, never unmarks, and that dry_run
// modifies nothing (#2).
func TestApplyPersistentNameRule(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`CREATE TABLE agents (
		agent_id TEXT PRIMARY KEY,
		node_name TEXT,
		persistent INTEGER DEFAULT 0,
		deleted_at TIMESTAMP NULL
	)`); err != nil {
		t.Fatal(err)
	}
	seed := []struct {
		id, name   string
		persistent int
	}{
		{"a1", "prod-web-01", 0},
		{"a2", "prod-db-01", 0},
		{"a3", "dev-web-01", 0},
		{"a4", "prod-cache-01", 1}, // already persistent: must not be re-counted or modified
		{"a5", "prod-db-02", 0},
	}
	for _, s := range seed {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, persistent, deleted_at) VALUES (?, ?, ?, NULL)`, s.id, s.name, s.persistent); err != nil {
			t.Fatal(err)
		}
	}
	re := regexp.MustCompile(`^prod-`)

	// dry-run: counts 3 matched non-persistent nodes (a1, a2, a5), no write.
	matched, applied, err := ApplyPersistentNameRule(database, re, true)
	if err != nil {
		t.Fatal(err)
	}
	if matched != 3 || applied != 0 {
		t.Fatalf("expected dry-run matched=3 applied=0, got matched=%d applied=%d", matched, applied)
	}
	var persistentCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE persistent = 1`).Scan(&persistentCount); err != nil {
		t.Fatal(err)
	}
	if persistentCount != 1 {
		t.Fatalf("expected 1 persistent after dry-run, got %d", persistentCount)
	}

	// real application: marks a1, a2, a5 (a4 already persistent, not re-counted).
	matched, applied, err = ApplyPersistentNameRule(database, re, false)
	if err != nil {
		t.Fatal(err)
	}
	if matched != 3 || applied != 3 {
		t.Fatalf("expected apply matched=3 applied=3, got matched=%d applied=%d", matched, applied)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE persistent = 1`).Scan(&persistentCount); err != nil {
		t.Fatal(err)
	}
	if persistentCount != 4 {
		t.Fatalf("expected 4 persistent after apply, got %d", persistentCount)
	}
	// a3 (dev-web-01) must not be marked.
	var devPersistent int
	if err := database.QueryRow(`SELECT persistent FROM agents WHERE agent_id = ?`, "a3").Scan(&devPersistent); err != nil {
		t.Fatal(err)
	}
	if devPersistent != 0 {
		t.Fatalf("expected dev node to stay non-persistent, got %d", devPersistent)
	}
}

// TestApplyNonPersistentNameRule verifies that the name rule marks persistent
// nodes whose name matches as NON-persistent, never marks a node persistent, and
// that dry_run modifies nothing (#2).
func TestApplyNonPersistentNameRule(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`CREATE TABLE agents (
		agent_id TEXT PRIMARY KEY,
		node_name TEXT,
		persistent INTEGER DEFAULT 0,
		deleted_at TIMESTAMP NULL
	)`); err != nil {
		t.Fatal(err)
	}
	seed := []struct {
		id, name   string
		persistent int
	}{
		{"a1", "dev-web-01", 1},
		{"a2", "test-db-01", 1},
		{"a3", "prod-web-01", 1},
		{"a4", "dev-cache-01", 0}, // already non-persistent: must not be re-counted or modified
		{"a5", "test-db-02", 1},
	}
	for _, s := range seed {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, persistent, deleted_at) VALUES (?, ?, ?, NULL)`, s.id, s.name, s.persistent); err != nil {
			t.Fatal(err)
		}
	}
	re := regexp.MustCompile(`^(dev|test)-`)

	// dry-run: counts 4 matched persistent nodes (a1, a2, a5, + a3? a3 is prod, no).
	// Matches: a1 (dev), a2 (test), a5 (test) = 3. a4 is already non-persistent, a3 is prod.
	matched, applied, err := ApplyNonPersistentNameRule(database, re, true)
	if err != nil {
		t.Fatal(err)
	}
	if matched != 3 || applied != 0 {
		t.Fatalf("expected dry-run matched=3 applied=0, got matched=%d applied=%d", matched, applied)
	}
	var nonPersistentCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE persistent = 0`).Scan(&nonPersistentCount); err != nil {
		t.Fatal(err)
	}
	if nonPersistentCount != 1 {
		t.Fatalf("expected 1 non-persistent after dry-run, got %d", nonPersistentCount)
	}

	// real application: marks a1, a2, a5 (a4 already non-persistent, not re-counted).
	matched, applied, err = ApplyNonPersistentNameRule(database, re, false)
	if err != nil {
		t.Fatal(err)
	}
	if matched != 3 || applied != 3 {
		t.Fatalf("expected apply matched=3 applied=3, got matched=%d applied=%d", matched, applied)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE persistent = 0`).Scan(&nonPersistentCount); err != nil {
		t.Fatal(err)
	}
	if nonPersistentCount != 4 {
		t.Fatalf("expected 4 non-persistent after apply, got %d", nonPersistentCount)
	}
	// a3 (prod-web-01) must not be marked non-persistent.
	var prodPersistent int
	if err := database.QueryRow(`SELECT persistent FROM agents WHERE agent_id = ?`, "a3").Scan(&prodPersistent); err != nil {
		t.Fatal(err)
	}
	if prodPersistent != 1 {
		t.Fatalf("expected prod node to stay persistent, got %d", prodPersistent)
	}
}
