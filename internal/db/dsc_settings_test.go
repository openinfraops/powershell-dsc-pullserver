package db

import (
	"database/sql"
	"regexp"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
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

// TestDscSettingsGroupDeploymentEnabled verifies the "deploy by group" master
// switch (group_deployment_enabled): the default is OFF (legacy behavior, no
// gating) and the value round-trips through Save/Get.
func TestDscSettingsGroupDeploymentEnabled(t *testing.T) {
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
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}

	// Default: the master switch is OFF (no gating, legacy behavior).
	settings, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if settings.GroupDeploymentEnabled {
		t.Fatalf("fresh default group_deployment_enabled = true, want false (off)")
	}

	// Turn it on and round-trip.
	settings.GroupDeploymentEnabled = true
	if err := SaveDscSettings(database, "sqlite", settings); err != nil {
		t.Fatal(err)
	}
	got, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if !got.GroupDeploymentEnabled {
		t.Fatalf("group_deployment_enabled was not persisted: %+v", got)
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

// importDriftTestDB creates an in-memory SQLite database with the dsc_settings
// row present (id=1) and all drift columns NULL.
func importDriftTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	database.SetMaxOpenConns(1)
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
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	return database
}

// TestImportDriftSettingsFromConfig_ImportsIntoNULL verifies that on an upgrade,
// config.json drift knobs are copied into dsc_settings when the DB value is NULL.
func TestImportDriftSettingsFromConfig_ImportsIntoNULL(t *testing.T) {
	database := importDriftTestDB(t)
	cfg := schema.HTTPConfig{
		EnableDriftDetection:       true,
		DriftDetectionIntervalMins: 15,
		DriftTransitionThreshold:   4,
		DriftPeriodHours:           12,
		DriftAlertRepeatMinutes:    90,
		DriftMaxResourcesPerReport: 500,
	}
	if err := ImportDriftSettingsFromConfig(database, "sqlite", cfg); err != nil {
		t.Fatalf("ImportDriftSettingsFromConfig: %v", err)
	}
	got, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if got.DriftEnabled == nil || !*got.DriftEnabled {
		t.Fatalf("expected drift_enabled=true imported, got %v", got.DriftEnabled)
	}
	if got.DriftDetectionIntervalMins == nil || *got.DriftDetectionIntervalMins != 15 {
		t.Fatalf("expected interval 15, got %v", got.DriftDetectionIntervalMins)
	}
	if got.DriftTransitionThreshold == nil || *got.DriftTransitionThreshold != 4 {
		t.Fatalf("expected threshold 4, got %v", got.DriftTransitionThreshold)
	}
	if got.DriftPeriodHours == nil || *got.DriftPeriodHours != 12 {
		t.Fatalf("expected period 12, got %v", got.DriftPeriodHours)
	}
	if got.DriftAlertRepeatMinutes == nil || *got.DriftAlertRepeatMinutes != 90 {
		t.Fatalf("expected repeat 90, got %v", got.DriftAlertRepeatMinutes)
	}
	if got.DriftMaxResourcesPerReport == nil || *got.DriftMaxResourcesPerReport != 500 {
		t.Fatalf("expected cap 500, got %v", got.DriftMaxResourcesPerReport)
	}
	if !got.LegacyImported {
		t.Fatal("expected legacy_imported=true after import")
	}
}

// TestImportDriftSettingsFromConfig_DoesNotOverrideExisting verifies that a
// value already present in the DB is never overwritten by config.json.
func TestImportDriftSettingsFromConfig_DoesNotOverrideExisting(t *testing.T) {
	database := importDriftTestDB(t)
	existing := 77
	if _, err := database.Exec(`UPDATE dsc_settings SET drift_max_resources_per_report = ? WHERE id = 1`, existing); err != nil {
		t.Fatal(err)
	}
	cfg := schema.HTTPConfig{DriftMaxResourcesPerReport: 500}
	if err := ImportDriftSettingsFromConfig(database, "sqlite", cfg); err != nil {
		t.Fatalf("ImportDriftSettingsFromConfig: %v", err)
	}
	got, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if got.DriftMaxResourcesPerReport == nil || *got.DriftMaxResourcesPerReport != existing {
		t.Fatalf("expected existing cap 77 preserved, got %v", got.DriftMaxResourcesPerReport)
	}
}

// TestImportDriftSettingsFromConfig_DoesNotImportFalseOrZero verifies that an
// explicit config.json false (indistinguishable from absent) and a zero integer
// are NOT imported, so the DB stays NULL and keeps falling back to the read-time
// default.
func TestImportDriftSettingsFromConfig_DoesNotImportFalseOrZero(t *testing.T) {
	database := importDriftTestDB(t)
	cfg := schema.HTTPConfig{
		EnableDriftDetection:       false,
		DriftDetectionIntervalMins: 0,
		DriftMaxResourcesPerReport: 0,
	}
	if err := ImportDriftSettingsFromConfig(database, "sqlite", cfg); err != nil {
		t.Fatalf("ImportDriftSettingsFromConfig: %v", err)
	}
	got, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if got.DriftEnabled != nil {
		t.Fatalf("expected drift_enabled to stay NULL, got %v", *got.DriftEnabled)
	}
	if got.DriftDetectionIntervalMins != nil || got.DriftMaxResourcesPerReport != nil {
		t.Fatalf("expected integer knobs to stay NULL, got interval=%v cap=%v", got.DriftDetectionIntervalMins, got.DriftMaxResourcesPerReport)
	}
}

// TestImportDriftSettingsFromConfig_Idempotent verifies that running the import
// a second time leaves the migrated values unchanged (the DB values are no
// longer NULL, so config.json is never re-applied).
func TestImportDriftSettingsFromConfig_Idempotent(t *testing.T) {
	database := importDriftTestDB(t)
	cfg := schema.HTTPConfig{DriftMaxResourcesPerReport: 500}
	if err := ImportDriftSettingsFromConfig(database, "sqlite", cfg); err != nil {
		t.Fatalf("first import: %v", err)
	}
	if err := ImportDriftSettingsFromConfig(database, "sqlite", cfg); err != nil {
		t.Fatalf("second import: %v", err)
	}
	got, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if got.DriftMaxResourcesPerReport == nil || *got.DriftMaxResourcesPerReport != 500 {
		t.Fatalf("expected cap 500 after second import, got %v", got.DriftMaxResourcesPerReport)
	}
}

// TestVersionIsOlder covers the version comparison used to detect an upgrade.
func TestVersionIsOlder(t *testing.T) {
	cases := []struct {
		db, app string
		want    bool
	}{
		{"1.15.1", "1.16.0", true},       // upgrade
		{"1.16.0", "1.16.0", false},      // same version
		{"1.17.0", "1.16.0", false},      // DB newer than app (downgrade)
		{"1.9.0", "1.16.0", true},        // numeric ordering, not lexicographic
		{"1.16.0", "1.16.1", true},       // patch bump
		{"1.16.0", "1.15.0", false},      // DB newer
		{"dev", "1.16.0", false},         // non-numeric DB -> not older
		{"1.16.0", "dev", false},         // non-numeric app -> not older
		{"", "1.16.0", false},            // empty -> not older
		{"1.16.0-beta", "1.16.0", false}, // prerelease suffix stripped, equal
	}
	for _, c := range cases {
		if got := versionIsOlder(c.db, c.app); got != c.want {
			t.Errorf("versionIsOlder(%q, %q) = %v, want %v", c.db, c.app, got, c.want)
		}
	}
}

// TestDscSettingsEphemeralReregistrationDefault locks in the roadmap item 7
// change: a NEW database (fresh install) defaults ephemeral_reregistration_mode
// to 'approval' (held for admin approval), while an existing database that
// already stored a valid value (e.g. 'allow') keeps it — the change must not
// retroactively touch existing rows. InitializeDscSettings only applies the
// 'approval' default when the stored value is invalid (degenerate case).
func TestDscSettingsEphemeralReregistrationDefault(t *testing.T) {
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
		t.Fatal(err)
	}

	// Fresh install: the row is created without the ephemeral column, so the
	// table default ('approval') applies.
	if _, err := database.Exec(`INSERT INTO dsc_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	settings, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if settings.EphemeralReregistrationMode != "approval" {
		t.Fatalf("fresh-install default = %q, want %q", settings.EphemeralReregistrationMode, "approval")
	}
	// InitializeDscSettings must not alter a valid 'approval' value.
	if settings, err = InitializeDscSettings(database, "sqlite"); err != nil {
		t.Fatal(err)
	} else if settings.EphemeralReregistrationMode != "approval" {
		t.Fatalf("InitializeDscSettings changed the fresh default to %q, want %q", settings.EphemeralReregistrationMode, "approval")
	}

	// Existing database that stored 'allow': a valid value is kept (the change
	// must not retroactively touch existing rows).
	if _, err := database.Exec(`UPDATE dsc_settings SET ephemeral_reregistration_mode = 'allow' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if settings, err = InitializeDscSettings(database, "sqlite"); err != nil {
		t.Fatal(err)
	} else if settings.EphemeralReregistrationMode != "allow" {
		t.Fatalf("existing 'allow' value was changed to %q, want it preserved", settings.EphemeralReregistrationMode)
	}

	// Degenerate case: an invalid stored value is reset to the 'approval' default.
	if _, err := database.Exec(`UPDATE dsc_settings SET ephemeral_reregistration_mode = 'bogus' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if settings, err = InitializeDscSettings(database, "sqlite"); err != nil {
		t.Fatal(err)
	} else if settings.EphemeralReregistrationMode != "approval" {
		t.Fatalf("invalid ephemeral value was not reset to %q, got %q", "approval", settings.EphemeralReregistrationMode)
	}
}

// TestDscSettingsRegistrationValidationDefault locks in the roadmap item 1
// default: a NEW database (fresh install) defaults registration_validation_mode
// to 'strict' (reject a malformed AgentId / empty NodeName). An existing
// database that already stored a valid value (e.g. 'lax') keeps it — the change
// must not retroactively touch existing rows. InitializeDscSettings only applies
// the 'strict' default when the stored value is invalid (degenerate case).
func TestDscSettingsRegistrationValidationDefault(t *testing.T) {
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
		t.Fatal(err)
	}

	// Fresh install: the table default ('strict') applies.
	if _, err := database.Exec(`INSERT INTO dsc_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	settings, err := GetDscSettings(database)
	if err != nil {
		t.Fatal(err)
	}
	if settings.RegistrationValidationMode != "strict" {
		t.Fatalf("fresh-install default = %q, want %q", settings.RegistrationValidationMode, "strict")
	}
	// InitializeDscSettings must not alter a valid 'strict' value.
	if settings, err = InitializeDscSettings(database, "sqlite"); err != nil {
		t.Fatal(err)
	} else if settings.RegistrationValidationMode != "strict" {
		t.Fatalf("InitializeDscSettings changed the fresh default to %q, want %q", settings.RegistrationValidationMode, "strict")
	}

	// Existing database that stored 'lax': a valid value is kept.
	if _, err := database.Exec(`UPDATE dsc_settings SET registration_validation_mode = 'lax' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if settings, err = InitializeDscSettings(database, "sqlite"); err != nil {
		t.Fatal(err)
	} else if settings.RegistrationValidationMode != "lax" {
		t.Fatalf("existing 'lax' value was changed to %q, want it preserved", settings.RegistrationValidationMode)
	}

	// Degenerate case: an invalid stored value is reset to the 'strict' default.
	if _, err := database.Exec(`UPDATE dsc_settings SET registration_validation_mode = 'bogus' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if settings, err = InitializeDscSettings(database, "sqlite"); err != nil {
		t.Fatal(err)
	} else if settings.RegistrationValidationMode != "strict" {
		t.Fatalf("invalid registration_validation_mode was not reset to %q, got %q", "strict", settings.RegistrationValidationMode)
	}
}

// TestEnsureDscSettingsSchema_UpgradeAddsRegistrationValidationMode simulates an
// EXISTING database whose dsc_settings table predates the
// registration_validation_mode column (the drift columns are all present). It
// verifies that EnsureDscSettingsSchema adds the missing column AND still
// proceeds past the pre-existing columns (a short-circuit here would leave the
// new column absent and GetDscSettings would fail with "no such column").
func TestEnsureDscSettingsSchema_UpgradeAddsRegistrationValidationMode(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	// Pre-existing table WITHOUT registration_validation_mode.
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
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}

	// The upgrade adds the missing column (idempotent across the existing ones).
	if err := EnsureDscSettingsSchema(database, "sqlite"); err != nil {
		t.Fatalf("EnsureDscSettingsSchema: %v", err)
	}
	settings, err := GetDscSettings(database)
	if err != nil {
		t.Fatalf("GetDscSettings after ensure: %v", err)
	}
	if settings.RegistrationValidationMode != "strict" {
		t.Fatalf("expected default 'strict' after upgrade, got %q", settings.RegistrationValidationMode)
	}

	// Running it again must be idempotent (no duplicate error, column kept).
	if err := EnsureDscSettingsSchema(database, "sqlite"); err != nil {
		t.Fatalf("EnsureDscSettingsSchema (2nd run): %v", err)
	}
	if settings, err = GetDscSettings(database); err != nil {
		t.Fatalf("GetDscSettings after re-ensure: %v", err)
	} else if settings.RegistrationValidationMode != "strict" {
		t.Fatalf("expected 'strict' preserved after re-ensure, got %q", settings.RegistrationValidationMode)
	}
}
