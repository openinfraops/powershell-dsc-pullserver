package store

import (
	"database/sql"
	"regexp"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// DscSettings groups the DSC server settings stored in the database (table
// dsc_settings, single row id=1). Unlike the config.json file configuration,
// these values can be hot-adjusted via the admin API without restarting the
// service.
//
//   - CertificateRotationEnabled: enables emitting the DSC-certificateRotation
//     header (§2.2.2.8 of MS-DSCPM) to nodes whose certificate is within the
//     renewal window. Opt-in (default 0).
//   - CertificateRenewalDays: renewal window, in days before the certificate
//     expires. Defaults to 30 days.
//   - ReregistrationMode: re-registration policy for persistent nodes.
//     Values: deny (default), approval, proof, window, allow.
//   - EphemeralReregistrationMode: re-registration policy for ephemeral nodes
//     (agents.persistent=0). Same values, but default approval: an ephemeral
//     node re-registration is accepted but the node is moved to
//     'pending_reregistration' until an admin approves it. This is the default
//     for NEW installations; existing databases keep their stored value.
//   - DefaultPersistent: default applied to NEW nodes (persistent or not).
//   - PersistentNameRegex: optional rule (RE2 regex, applied on
//     agents.node_name) that MARKS any node whose name matches as persistent.
//     The rule only hardens: it never unmarks a node.
//   - NonPersistentNameRegex: optional rule (RE2 regex, applied on
//     agents.node_name) that MARKS any node whose name matches as
//     NON-persistent. The inverse of PersistentNameRegex: it only loosens — it
//     never marks a node as persistent. On a name that matches BOTH rules, the
//     non-persistent rule wins.
type DscSettings struct {
	CertificateRotationEnabled  bool    `json:"certificate_rotation_enabled"`
	CertificateRenewalDays      int     `json:"certificate_renewal_days"`
	ReregistrationMode          string  `json:"reregistration_mode"`
	EphemeralReregistrationMode string  `json:"ephemeral_reregistration_mode"`
	DefaultPersistent           bool    `json:"default_persistent"`
	PersistentNameRegex         *string `json:"persistent_name_regex"`
	NonPersistentNameRegex      *string `json:"non_persistent_name_regex"`
	// Drift settings. These are pointers so that a NULL database value means
	// "not configured" (fall back to config.json / built-in defaults); an
	// explicitly set value (even false / 0) is authoritative. See
	// ResolveDriftConfig.
	DriftEnabled               *bool `json:"drift_enabled"`
	DriftDetectionIntervalMins *int  `json:"drift_detection_interval_mins"`
	DriftTransitionThreshold   *int  `json:"drift_transition_threshold"`
	DriftPeriodHours           *int  `json:"drift_period_hours"`
	DriftAlertRepeatMinutes    *int  `json:"drift_alert_repeat_minutes"`
	DriftMaxResourcesPerReport *int  `json:"drift_max_resources_per_report"`
	// RegistrationValidationMode is the AgentId/NodeName registration policy
	// (roadmap item 1): "strict" (default) rejects a malformed AgentId or an
	// empty NodeName with 400; "lax" accepts it but records an observational
	// audit entry (agent.register_validation).
	RegistrationValidationMode string `json:"registration_validation_mode"`
	// GroupDeploymentEnabled is the master switch for the "deploy by group"
	// (progressive rollout) mode. When false (default) the server behaves
	// exactly as before: every node is served its configuration with no gating.
	// When true, the rollout is gated per deployment group (dependencies +
	// promotion thresholds), with orphaned nodes (no effective group) served
	// last as the final ring.
	GroupDeploymentEnabled bool `json:"group_deployment_enabled"`
	// QuarantineEnabled is the switch for node quarantine (F2). When false
	// (default on an upgrade, i.e. a database that already holds agents), a node
	// with no tag and no matching rule is treated like an Orphan and served last,
	// exactly as before 2.0.0. When true (default on a fresh install), such a node
	// is quarantined (never served) until an admin tags it or forces it into a
	// ring. All quarantine consumers read it once (see quarantineEnabled).
	QuarantineEnabled bool `json:"quarantine_enabled"`
	// SamlAllowMutableNameID is the SEC4/F15 escape hatch: when true, a SAML
	// NameID whose format is mutable (emailAddress, unspecified or empty) is still
	// accepted to bind a federated identity. Fresh install default is false.
	// When false, such a login is refused (only persistent or a configured
	// user_mapping.subject claim is stable by contract).
	SamlAllowMutableNameID bool   `json:"saml_allow_mutable_nameid"`
	LegacyImported         bool   `json:"-"`
	UpdatedAt              string `json:"-"`
}

// GetDscSettings reads the single row (id=1) of the dsc_settings table.
func GetDscSettings(database *sql.DB) (DscSettings, error) {
	var settings DscSettings
	err := database.QueryRow(`SELECT certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, non_persistent_name_regex, drift_enabled, drift_detection_interval_mins, drift_transition_threshold, drift_period_hours, drift_alert_repeat_minutes, drift_max_resources_per_report, legacy_imported, registration_validation_mode, group_deployment_enabled FROM dsc_settings WHERE id = 1`).Scan(
		&settings.CertificateRotationEnabled,
		&settings.CertificateRenewalDays,
		&settings.ReregistrationMode,
		&settings.EphemeralReregistrationMode,
		&settings.DefaultPersistent,
		&settings.PersistentNameRegex,
		&settings.NonPersistentNameRegex,
		&settings.DriftEnabled,
		&settings.DriftDetectionIntervalMins,
		&settings.DriftTransitionThreshold,
		&settings.DriftPeriodHours,
		&settings.DriftAlertRepeatMinutes,
		&settings.DriftMaxResourcesPerReport,
		&settings.LegacyImported,
		&settings.RegistrationValidationMode,
		&settings.GroupDeploymentEnabled,
	)
	if err != nil {
		return settings, err
	}
	// F2 — quarantine_enabled may be absent on a legacy database (the column is
	// added by the 0001_initial baseline migration on upgrade). Read it separately
	// so a missing column reads as "off" instead of failing the whole settings
	// read.
	settings.QuarantineEnabled, err = quarantineEnabled(database)
	if err != nil {
		return settings, err
	}
	// SEC4/F15 — saml_allow_mutable_nameid is added by the 2.0.0 migration; on a
	// test/legacy database that has not applied it the column is absent, so read
	// it separately and default to "off" (refuse mutable NameID formats).
	settings.SamlAllowMutableNameID, err = samlAllowMutableNameID(database)
	if err != nil {
		return settings, err
	}
	return settings, nil
}

// SaveDscSettings writes the single row (id=1) of the dsc_settings table, as an
// UPDATE if it exists, otherwise as an INSERT. The behavior differs per driver
// (SQLite: ON CONFLICT; MSSQL: IF EXISTS/ELSE).
func SaveDscSettings(database *sql.DB, driver string, settings DscSettings) error {
	now := NowValue(driver)
	if IsMSSQL(driver) {
		_, err := database.Exec(`IF EXISTS (SELECT 1 FROM dsc_settings WHERE id = 1)
UPDATE dsc_settings SET certificate_rotation_enabled = ?, certificate_renewal_days = ?, reregistration_mode = ?, ephemeral_reregistration_mode = ?, default_persistent = ?, persistent_name_regex = ?, non_persistent_name_regex = ?, drift_enabled = ?, drift_detection_interval_mins = ?, drift_transition_threshold = ?, drift_period_hours = ?, drift_alert_repeat_minutes = ?, drift_max_resources_per_report = ?, legacy_imported = ?, registration_validation_mode = ?, group_deployment_enabled = ?, updated_at = ? WHERE id = 1
ELSE
INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, non_persistent_name_regex, drift_enabled, drift_detection_interval_mins, drift_transition_threshold, drift_period_hours, drift_alert_repeat_minutes, drift_max_resources_per_report, legacy_imported, registration_validation_mode, group_deployment_enabled) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.NonPersistentNameRegex, settings.DriftEnabled, settings.DriftDetectionIntervalMins, settings.DriftTransitionThreshold, settings.DriftPeriodHours, settings.DriftAlertRepeatMinutes, settings.DriftMaxResourcesPerReport, settings.LegacyImported, settings.RegistrationValidationMode, settings.GroupDeploymentEnabled, now,
			settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.NonPersistentNameRegex, settings.DriftEnabled, settings.DriftDetectionIntervalMins, settings.DriftTransitionThreshold, settings.DriftPeriodHours, settings.DriftAlertRepeatMinutes, settings.DriftMaxResourcesPerReport, settings.LegacyImported, settings.RegistrationValidationMode, settings.GroupDeploymentEnabled,
		)
		if err != nil {
			return err
		}
		if err := saveSamlAllowMutableNameID(database, settings.SamlAllowMutableNameID); err != nil {
			return err
		}
		return saveQuarantineEnabled(database, settings.QuarantineEnabled)
	}
	_, err := database.Exec(`INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, non_persistent_name_regex, drift_enabled, drift_detection_interval_mins, drift_transition_threshold, drift_period_hours, drift_alert_repeat_minutes, drift_max_resources_per_report, legacy_imported, registration_validation_mode, group_deployment_enabled, updated_at)
VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET certificate_rotation_enabled = excluded.certificate_rotation_enabled, certificate_renewal_days = excluded.certificate_renewal_days, reregistration_mode = excluded.reregistration_mode, ephemeral_reregistration_mode = excluded.ephemeral_reregistration_mode, default_persistent = excluded.default_persistent, persistent_name_regex = excluded.persistent_name_regex, non_persistent_name_regex = excluded.non_persistent_name_regex, drift_enabled = excluded.drift_enabled, drift_detection_interval_mins = excluded.drift_detection_interval_mins, drift_transition_threshold = excluded.drift_transition_threshold, drift_period_hours = excluded.drift_period_hours, drift_alert_repeat_minutes = excluded.drift_alert_repeat_minutes, drift_max_resources_per_report = excluded.drift_max_resources_per_report, legacy_imported = excluded.legacy_imported, registration_validation_mode = excluded.registration_validation_mode, group_deployment_enabled = excluded.group_deployment_enabled, updated_at = ?`,
		settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.NonPersistentNameRegex, settings.DriftEnabled, settings.DriftDetectionIntervalMins, settings.DriftTransitionThreshold, settings.DriftPeriodHours, settings.DriftAlertRepeatMinutes, settings.DriftMaxResourcesPerReport, settings.LegacyImported, settings.RegistrationValidationMode, settings.GroupDeploymentEnabled, now, now,
	)
	if err != nil {
		return err
	}
	if err := saveSamlAllowMutableNameID(database, settings.SamlAllowMutableNameID); err != nil {
		return err
	}
	return saveQuarantineEnabled(database, settings.QuarantineEnabled)
}

// saveSamlAllowMutableNameID writes the SEC4/F15 mutable-NameID escape hatch. It
// runs after the main dsc_settings write so a database that does not yet have the
// column (a test DB or one that predates the 2.0.0 migration) does not fail the
// whole save: on such a database the feature is off and the column is added by
// the migration (or the ensure helper) later.
func saveSamlAllowMutableNameID(database *sql.DB, enabled bool) error {
	if _, err := database.Exec(`UPDATE dsc_settings SET saml_allow_mutable_nameid = ? WHERE id = 1`, enabled); err != nil && !isMissingColumn(err) {
		return err
	}
	return nil
}

// samlAllowMutableNameID reports whether mutable SAML NameID formats are accepted
// (SEC4/F15). A missing column in a database that predates the 2.0.0 migration
// means "off" (refuse mutable formats). Any other error is surfaced so callers
// can fail closed.
func samlAllowMutableNameID(database *sql.DB) (bool, error) {
	var enabled bool
	err := database.QueryRow(`SELECT COALESCE(saml_allow_mutable_nameid, 0) FROM dsc_settings WHERE id = 1`).Scan(&enabled)
	if err != nil {
		if isMissingTable(err) || isMissingColumn(err) {
			return false, nil
		}
		return false, err
	}
	return enabled, nil
}

// SamlAllowMutableNameID reports whether mutable SAML NameID formats are accepted
// (SEC4/F15). Exported wrapper for the SAML login handler. On a real read error
// it returns false (fail closed: refuse mutable formats).
func SamlAllowMutableNameID(database *sql.DB) bool {
	on, err := samlAllowMutableNameID(database)
	if err != nil {
		logs.Warnf("[SAML] Failed to read saml_allow_mutable_nameid: %v", err)
		return false
	}
	return on
}

// saveQuarantineEnabled writes the F2 quarantine switch. It runs after the main
// dsc_settings write so a legacy database that does not yet have the
// quarantine_enabled column does not fail the whole save: on such a database the
// feature is off and the column is added later by the 0001_initial baseline
// migration.
func saveQuarantineEnabled(database *sql.DB, enabled bool) error {
	if _, err := database.Exec(`UPDATE dsc_settings SET quarantine_enabled = ? WHERE id = 1`, enabled); err != nil && !isMissingColumn(err) {
		return err
	}
	return nil
}

// ApplyPersistentNameRule marks as persistent (persistent = 1) every NON
// persistent node whose name (agents.node_name) matches the provided RE2 regex.
// The rule only hardens: it never unmarks a node. If dryRun is true, it only
// counts the nodes that would match (no write). Returns the number of matched
// nodes and the number modified.
//
// Matching is done in Go (not SQL) because neither SQLite nor MSSQL offers a
// portable REGEXP operator; the RE2 regex (package regexp) runs in linear time,
// so it is immune to catastrophic backtracking attacks.
func ApplyPersistentNameRule(database *sql.DB, re *regexp.Regexp, dryRun bool) (matched, applied int, err error) {
	rows, err := database.Query(`SELECT agent_id, node_name FROM agents WHERE persistent = 0 AND deleted_at IS NULL`)
	if err != nil {
		return 0, 0, err
	}
	var ids []string
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return 0, 0, err
		}
		if re.MatchString(name) {
			matched++
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if dryRun {
		return matched, 0, nil
	}
	for _, id := range ids {
		if _, err := database.Exec(`UPDATE agents SET persistent = 1 WHERE agent_id = ? AND persistent = 0`, id); err != nil {
			return matched, applied, err
		}
		applied++
	}
	return matched, applied, nil
}

// ApplyNonPersistentNameRule marks as NON-persistent (persistent = 0) every
// persistent node whose name (agents.node_name) matches the provided RE2 regex.
// The rule only loosens: it never marks a node as persistent. If dryRun is true,
// it only counts the nodes that would match (no write). Returns the number of
// matched nodes and the number modified.
//
// Matching is done in Go (not SQL) for the same portability/safety reasons as
// ApplyPersistentNameRule (RE2 = linear time, no ReDoS).
func ApplyNonPersistentNameRule(database *sql.DB, re *regexp.Regexp, dryRun bool) (matched, applied int, err error) {
	rows, err := database.Query(`SELECT agent_id, node_name FROM agents WHERE persistent = 1 AND deleted_at IS NULL`)
	if err != nil {
		return 0, 0, err
	}
	var ids []string
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return 0, 0, err
		}
		if re.MatchString(name) {
			matched++
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if dryRun {
		return matched, 0, nil
	}
	for _, id := range ids {
		if _, err := database.Exec(`UPDATE agents SET persistent = 0 WHERE agent_id = ? AND persistent = 1`, id); err != nil {
			return matched, applied, err
		}
		applied++
	}
	return matched, applied, nil
}

// defaultReregistrationMode is the mode applied when dsc_settings does not carry
// one (a row existing before the re-registration policy) or when an unknown value is stored.
const defaultReregistrationMode = "deny"

// ephemeralReregistrationModeDefault is the default mode for ephemeral
// (non-persistent) nodes. approval: an ephemeral node re-registration is
// accepted but the node is moved to 'pending_reregistration' until an admin
// approves it. This is the default for NEW installations (the CREATE TABLE /
// ALTER TABLE column default). Existing databases keep their stored value; the
// operator can set deny/proof/window/allow explicitly.
const ephemeralReregistrationModeDefault = "approval"

// validReregistrationModeDB restricts the accepted values for the
// re-registration policy of persistent and ephemeral nodes.
func validReregistrationModeDB(mode string) bool {
	switch mode {
	case "deny", "approval", "proof", "window", "allow":
		return true
	}
	return false
}

// defaultRegistrationValidationMode is the mode applied when dsc_settings does
// not carry one (a row created before it existed) or when an unknown value is
// stored. strict: a registration carrying a malformed AgentId or an empty
// NodeName is REJECTED (400). lax: it is accepted but audited (v1.16 behavior).
const defaultRegistrationValidationMode = "strict"

// validRegistrationValidationModeDB restricts the accepted values for the
// registration AgentId/NodeName validation mode (roadmap item 1).
func validRegistrationValidationModeDB(mode string) bool {
	switch mode {
	case "lax", "strict":
		return true
	}
	return false
}

// ImportDriftSettingsFromConfig migrates the drift-detection knobs from the
// configuration file into the database (dsc_settings), one-way, on an upgrade.
//
// It copies each drift knob from config.json into dsc_settings ONLY when the
// database value is NULL (not configured there). A value already present in the
// database is never overwritten. This turns the database into the authoritative
// source once migrated, so an existing deployment whose drift settings live in
// config.json moves them to the shared database exactly once.
//
// Boolean knob semantics: config.json uses a plain bool (default false), so an
// absent key is indistinguishable from an explicit false. To avoid wrongly
// freezing "disabled", only an explicit true is imported; a false/absent value
// leaves the database NULL, falling back to config.json / the read-time default.
// Integer knobs are imported only when config.json sets them to a positive value.
func ImportDriftSettingsFromConfig(database *sql.DB, driver string, cfg config.HTTPConfig) error {
	settings, err := GetDscSettings(database)
	if err != nil {
		return err
	}
	changed := false

	if settings.DriftEnabled == nil && cfg.EnableDriftDetection {
		v := true
		settings.DriftEnabled = &v
		changed = true
	}
	if settings.DriftDetectionIntervalMins == nil && cfg.DriftDetectionIntervalMins > 0 {
		v := cfg.DriftDetectionIntervalMins
		settings.DriftDetectionIntervalMins = &v
		changed = true
	}
	if settings.DriftTransitionThreshold == nil && cfg.DriftTransitionThreshold > 0 {
		v := cfg.DriftTransitionThreshold
		settings.DriftTransitionThreshold = &v
		changed = true
	}
	if settings.DriftPeriodHours == nil && cfg.DriftPeriodHours > 0 {
		v := cfg.DriftPeriodHours
		settings.DriftPeriodHours = &v
		changed = true
	}
	if settings.DriftAlertRepeatMinutes == nil && cfg.DriftAlertRepeatMinutes > 0 {
		v := cfg.DriftAlertRepeatMinutes
		settings.DriftAlertRepeatMinutes = &v
		changed = true
	}
	if settings.DriftMaxResourcesPerReport == nil && cfg.DriftMaxResourcesPerReport > 0 {
		v := cfg.DriftMaxResourcesPerReport
		settings.DriftMaxResourcesPerReport = &v
		changed = true
	}
	if !changed {
		return nil
	}
	// The row already exists (GetDscSettings succeeded) and may have been updated
	// by InitializeDscSettings; preserve the imported marker.
	settings.LegacyImported = true
	if err := SaveDscSettings(database, driver, settings); err != nil {
		return err
	}
	logs.Infof("[INITDB] Migrated drift-detection settings from config.json into dsc_settings (values already present in the database were left untouched).")
	return nil
}

// InitializeDscSettings ensures the row (id=1) exists and that the retained
// values are sound (applicable defaults). Returns the current settings.
func InitializeDscSettings(database *sql.DB, driver string) (DscSettings, error) {
	settings, err := GetDscSettings(database)
	if err != nil {
		return DscSettings{}, err
	}
	changed := false
	if settings.CertificateRenewalDays <= 0 {
		settings.CertificateRenewalDays = 30
		changed = true
	}
	if !validReregistrationModeDB(settings.ReregistrationMode) {
		// Row existing before the re-registration policy: apply the default (deny), the safest.
		settings.ReregistrationMode = defaultReregistrationMode
		changed = true
	}
	if !validReregistrationModeDB(settings.EphemeralReregistrationMode) {
		// Default for ephemeral nodes on a new install: approval (moves a
		// re-registering node to pending_reregistration until an admin approves).
		settings.EphemeralReregistrationMode = ephemeralReregistrationModeDefault
		changed = true
	}
	if !settings.LegacyImported {
		settings.LegacyImported = true
		changed = true
	}
	if !validRegistrationValidationModeDB(settings.RegistrationValidationMode) {
		// Default on an upgrade (row created before the setting) or on an
		// unknown value: strict (reject a malformed AgentId / empty NodeName).
		settings.RegistrationValidationMode = defaultRegistrationValidationMode
		changed = true
	}
	if changed {
		if err := SaveDscSettings(database, driver, settings); err != nil {
			return DscSettings{}, err
		}
	}
	// The "allow" mode permits any re-registration of a persistent node:
	// it is the most permissive mode, so it is clearly flagged at startup.
	if settings.ReregistrationMode == "allow" {
		logs.Warnf("[INITDB] dsc_settings.reregistration_mode=allow: re-registration of persistent nodes is permitted (no proof, no approval). This weakens the identity guarantee.")
	}
	return settings, nil
}
