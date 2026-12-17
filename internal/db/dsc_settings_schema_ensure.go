package db

import (
	"database/sql"
	"strings"
)

// EnsureDscSettingsSchema adds the missing columns to the dsc_settings table for
// already-created databases (CREATE TABLE IF NOT EXISTS does not modify existing
// tables). Each addition is idempotent.
func EnsureDscSettingsSchema(database *sql.DB, driver string) error {
	if driver == "mssql" || driver == "sqlserver" {
		_, err := database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'reregistration_mode') ALTER TABLE dsc_settings ADD reregistration_mode NVARCHAR(20) NOT NULL DEFAULT 'deny'`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'default_persistent') ALTER TABLE dsc_settings ADD default_persistent BIT NOT NULL DEFAULT 1`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'persistent_name_regex') ALTER TABLE dsc_settings ADD persistent_name_regex NVARCHAR(500) NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'non_persistent_name_regex') ALTER TABLE dsc_settings ADD non_persistent_name_regex NVARCHAR(500) NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'ephemeral_reregistration_mode') ALTER TABLE dsc_settings ADD ephemeral_reregistration_mode NVARCHAR(20) NOT NULL DEFAULT 'approval'`)
		if err != nil {
			return err
		}
		// Drift-detection settings. NULL means "not configured" (fall back to
		// config.json / built-in defaults), so an explicit value (even false /
		// 0) is authoritative. See ResolveDriftConfig.
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'drift_enabled') ALTER TABLE dsc_settings ADD drift_enabled BIT NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'drift_detection_interval_mins') ALTER TABLE dsc_settings ADD drift_detection_interval_mins INT NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'drift_transition_threshold') ALTER TABLE dsc_settings ADD drift_transition_threshold INT NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'drift_period_hours') ALTER TABLE dsc_settings ADD drift_period_hours INT NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'drift_alert_repeat_minutes') ALTER TABLE dsc_settings ADD drift_alert_repeat_minutes INT NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'drift_max_resources_per_report') ALTER TABLE dsc_settings ADD drift_max_resources_per_report INT NULL`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'registration_validation_mode') ALTER TABLE dsc_settings ADD registration_validation_mode NVARCHAR(20) NOT NULL DEFAULT 'strict'`)
		if err != nil {
			return err
		}
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'group_deployment_enabled') ALTER TABLE dsc_settings ADD group_deployment_enabled BIT NOT NULL DEFAULT 0`)
		if err != nil {
			return err
		}
		// Progressive rollout (Partite B): how many agents the monitor re-resolves
		// per tick (batch of the cached membership refresh), stored in the database
		// so an operator can tune it without redeploying. NULL = use the default.
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'rollout_membership_refresh_batch') ALTER TABLE dsc_settings ADD rollout_membership_refresh_batch INT NULL`)
		if err != nil {
			return err
		}
		// Progressive rollout (Partite B): global deployment pause. When 1 the
		// rollout is suspended for every ring (a clean stop) without opening the
		// gate or clearing the membership. NULL/0 = not paused.
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'group_deployment_paused') ALTER TABLE dsc_settings ADD group_deployment_paused BIT NOT NULL DEFAULT 0`)
		if err != nil {
			return err
		}
		// R10 — global configuration revision counter (see the SQLite remark).
		_, err = database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'dsc_settings' AND COLUMN_NAME = 'config_revision') ALTER TABLE dsc_settings ADD config_revision INT NOT NULL DEFAULT 0`)
		return err
	}
	_, err := database.Exec(`ALTER TABLE dsc_settings ADD COLUMN reregistration_mode TEXT NOT NULL DEFAULT 'deny'`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'approval'`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN default_persistent INTEGER NOT NULL DEFAULT 1`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN persistent_name_regex TEXT NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN non_persistent_name_regex TEXT NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	// Drift-detection settings. NULL means "not configured" (fall back to
	// config.json / built-in defaults), so an explicit value (even false / 0) is
	// authoritative. See ResolveDriftConfig.
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN drift_enabled INTEGER NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN drift_detection_interval_mins INTEGER NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN drift_transition_threshold INTEGER NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN drift_period_hours INTEGER NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN drift_alert_repeat_minutes INTEGER NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN drift_max_resources_per_report INTEGER NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN registration_validation_mode TEXT NOT NULL DEFAULT 'strict'`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN group_deployment_enabled INTEGER NOT NULL DEFAULT 0`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	// Progressive rollout (Partie B): membership refresh batch per tick. NULL =
	// use the default (1000). Stored in the database so it can be tuned live.
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN rollout_membership_refresh_batch INTEGER NULL`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	// Progressive rollout (Partie B): global deployment pause. 1 = suspended for
	// every ring (clean stop, gate stays, membership stays). NULL/0 = not paused.
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN group_deployment_paused INTEGER NOT NULL DEFAULT 0`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	// R10 — global configuration revision counter. Bumped on every configuration
	// publish so the pull path can detect (at O(1) cost) that a persisted gate
	// decision predates a publish, instead of recomputing the ring version per
	// pull. Legacy rows default to 0.
	_, err = database.Exec(`ALTER TABLE dsc_settings ADD COLUMN config_revision INTEGER NOT NULL DEFAULT 0`)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		// Column already present: move on to the next one.
	} else if err != nil {
		return err
	}
	return nil
}
