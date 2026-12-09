package db

import (
	"database/sql"
	"regexp"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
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
//   - ReregistrationMode: re-registration policy for persistent nodes (#87).
//     Values: deny (default), approval, proof, window, allow.
//   - EphemeralReregistrationMode: re-registration policy for ephemeral nodes
//     (agents.persistent=0). Same values, but default allow: unlike persistent
//     nodes, an ephemeral node re-registers freely while no hardening is
//     configured.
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
	LegacyImported             bool  `json:"-"`
	UpdatedAt                  string `json:"-"`
}

// GetDscSettings reads the single row (id=1) of the dsc_settings table.
func GetDscSettings(database *sql.DB) (DscSettings, error) {
	var settings DscSettings
	err := database.QueryRow(`SELECT certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, non_persistent_name_regex, drift_enabled, drift_detection_interval_mins, drift_transition_threshold, drift_period_hours, drift_alert_repeat_minutes, legacy_imported FROM dsc_settings WHERE id = 1`).Scan(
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
		&settings.LegacyImported,
	)
	return settings, err
}

// SaveDscSettings writes the single row (id=1) of the dsc_settings table, as an
// UPDATE if it exists, otherwise as an INSERT. The behavior differs per driver
// (SQLite: ON CONFLICT; MSSQL: IF EXISTS/ELSE).
func SaveDscSettings(database *sql.DB, driver string, settings DscSettings) error {
	nowExpr := NowExpr(driver)
	if driver == "mssql" || driver == "sqlserver" {
		_, err := database.Exec(`IF EXISTS (SELECT 1 FROM dsc_settings WHERE id = 1)
UPDATE dsc_settings SET certificate_rotation_enabled = ?, certificate_renewal_days = ?, reregistration_mode = ?, ephemeral_reregistration_mode = ?, default_persistent = ?, persistent_name_regex = ?, non_persistent_name_regex = ?, drift_enabled = ?, drift_detection_interval_mins = ?, drift_transition_threshold = ?, drift_period_hours = ?, drift_alert_repeat_minutes = ?, legacy_imported = ?, updated_at = `+nowExpr+` WHERE id = 1
ELSE
INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, non_persistent_name_regex, drift_enabled, drift_detection_interval_mins, drift_transition_threshold, drift_period_hours, drift_alert_repeat_minutes, legacy_imported) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.NonPersistentNameRegex, settings.DriftEnabled, settings.DriftDetectionIntervalMins, settings.DriftTransitionThreshold, settings.DriftPeriodHours, settings.DriftAlertRepeatMinutes, settings.LegacyImported,
			settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.NonPersistentNameRegex, settings.DriftEnabled, settings.DriftDetectionIntervalMins, settings.DriftTransitionThreshold, settings.DriftPeriodHours, settings.DriftAlertRepeatMinutes, settings.LegacyImported,
		)
		return err
	}
	_, err := database.Exec(`INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, non_persistent_name_regex, drift_enabled, drift_detection_interval_mins, drift_transition_threshold, drift_period_hours, drift_alert_repeat_minutes, legacy_imported, updated_at)
VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, `+nowExpr+`)
ON CONFLICT(id) DO UPDATE SET certificate_rotation_enabled = excluded.certificate_rotation_enabled, certificate_renewal_days = excluded.certificate_renewal_days, reregistration_mode = excluded.reregistration_mode, ephemeral_reregistration_mode = excluded.ephemeral_reregistration_mode, default_persistent = excluded.default_persistent, persistent_name_regex = excluded.persistent_name_regex, non_persistent_name_regex = excluded.non_persistent_name_regex, drift_enabled = excluded.drift_enabled, drift_detection_interval_mins = excluded.drift_detection_interval_mins, drift_transition_threshold = excluded.drift_transition_threshold, drift_period_hours = excluded.drift_period_hours, drift_alert_repeat_minutes = excluded.drift_alert_repeat_minutes, legacy_imported = excluded.legacy_imported, updated_at = `+nowExpr+``,
		settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.NonPersistentNameRegex, settings.DriftEnabled, settings.DriftDetectionIntervalMins, settings.DriftTransitionThreshold, settings.DriftPeriodHours, settings.DriftAlertRepeatMinutes, settings.LegacyImported,
	)
	return err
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
// one (a row existing before #87) or when an unknown value is stored.
const defaultReregistrationMode = "deny"

// ephemeralReregistrationModeDefault is the default mode for ephemeral
// (non-persistent) nodes. allow: unlike a persistent node, an ephemeral node
// re-registers freely while no hardening is configured. The operator can harden
// it (deny/approval/proof/window).
const ephemeralReregistrationModeDefault = "allow"

// validReregistrationModeDB restricts the accepted values for the
// re-registration policy of persistent and ephemeral nodes (#87).
func validReregistrationModeDB(mode string) bool {
	switch mode {
	case "deny", "approval", "proof", "window", "allow":
		return true
	}
	return false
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
		// Row existing before #87: apply the default (deny), the safest.
		settings.ReregistrationMode = defaultReregistrationMode
		changed = true
	}
	if !validReregistrationModeDB(settings.EphemeralReregistrationMode) {
		// Default for ephemeral nodes: allow (free re-registration).
		settings.EphemeralReregistrationMode = ephemeralReregistrationModeDefault
		changed = true
	}
	if !settings.LegacyImported {
		settings.LegacyImported = true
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
		_ = logs.WriteLogFile("WARNING [INITDB] dsc_settings.reregistration_mode=allow: re-registration of persistent nodes is permitted (no proof, no approval). This weakens the identity guarantee.")
	}
	return settings, nil
}
