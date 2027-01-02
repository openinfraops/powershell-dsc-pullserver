package store

import (
	"database/sql"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/version"
)

// readDBVersion returns the stored database version (dsc_infra_info.db_version),
// or "" when it cannot be read (fresh database, or the table/row does not exist
// yet). It is called before the schema is applied so the pre-upgrade value is
// preserved for the config.json -> database migration check.
func readDBVersion(database *sql.DB) string {
	var v string
	err := database.QueryRow(`SELECT db_version FROM dsc_infra_info WHERE id = 1`).Scan(&v)
	if err != nil {
		return ""
	}
	return v
}

// versionIsOlder reports whether a version (e.g. "1.15.1") is strictly older
// than another (e.g. "2.0.0-rc1"). It uses the same ordering as the in-app
// release check (internal/platform/version): dotted numeric segments first (not
// lexicographically), then a version without a "-rcN" suffix (the final release)
// is newer than a candidate, and two "-rcN" suffixes compare by N. A malformed
// or non-numeric string ("dev", "none") is treated as not older. It is used to
// detect a database upgrade so the config.json -> database drift-settings
// migration runs once.
func versionIsOlder(dbVersion, appVersion string) bool {
	cmp, ok := version.Compare(dbVersion, appVersion)
	return ok && cmp < 0
}

// InitDB initializes the database from the SQL schema (CREATE IF NOT EXISTS).
func InitDB(cfg *config.DBConfig) {
	database, err := OpenDB(cfg)
	if err != nil {
		logs.Errorf("[INITDB] Failed to open DB: %s", err.Error())
		os.Exit(1)
	}
	defer database.Close()

	// Record the stored database version BEFORE the schema is run: the schema
	// file re-stamps db_version to the current app version on every startup, so
	// reading it afterwards would never reveal that this is an upgrade.
	origDBVersion := readDBVersion(database)

	// Apply the versioned migration runner (F26/FN3): it is the single source of
	// truth for the schema. On a fresh database it builds the whole baseline
	// (0001_initial, which folds in the old *_schema_ensure.go statements); on a
	// database created by the old schema+ensure code it stamps the baseline and
	// applies only the migrations after it. It refuses to start on an invalid or
	// library-mismatched schema (a modified migration or a newer database).
	if err := Migrate(database, cfg.Driver); err != nil {
		logs.Errorf("[INITDB] Failed to apply migrations: %s", err.Error())
		os.Exit(1)
	}

	// rc3 item 8: backfill configuration_model.mof_sha256 for rows created before
	// the column existed (or by a write path that missed it). Run in Go so SQLite
	// and SQL Server give identical results (SQLite has no SHA-256); idempotent,
	// never blocks startup (currentChecksumForConfig lazily repairs on first read).
	// It must run BEFORE BackfillConfigApplyState, which reads mof_sha256.
	if err := BackfillMofSHA256(database); err != nil {
		logs.Errorf("[INITDB] Failed to backfill mof_sha256: %s", err.Error())
		os.Exit(1)
	}

	// rc3 item 1: backfill agents.config_apply_state for rows that the migration
	// created with the default and that have never been transitioned. It runs in
	// Go because the current target checksum cannot be computed in pure SQL
	// (SQLite has no SHA-256); it is idempotent and never blocks startup.
	if err := BackfillConfigApplyState(database, cfg.Driver); err != nil {
		logs.Errorf("[INITDB] Failed to backfill config_apply_state: %s", err.Error())
		os.Exit(1)
	}

	// Complete the API-token migration: revoke any token that still lacks a
	// token_sha256 digest. The legacy bcrypt verification path is retired, so
	// such tokens can never be validated; deactivating them makes the cutover
	// visible and forces the user to create a new token.
	if n, affected, err := RevokeLegacyAPITokens(database, cfg.Driver); err != nil {
		logs.Errorf("[INITDB] Failed to revoke legacy API tokens: %s", err.Error())
		os.Exit(1)
	} else if n > 0 {
		logs.Infof("[INITDB] Revoked %d legacy API token(s) without a SHA-256 digest (the bcrypt verification path was retired); users must create new tokens.", n)
		// Surface a reviewable security notification so the operator is warned in
		// the web console that those tokens were invalidated and must be recreated.
		// It identifies each affected token (label) and its owner (user email).
		target, actor, details := describeLegacyAPITokens(n, affected)
		if secErr := InsertOrBumpSecurityNotification(database, cfg.Driver, "api_token.legacy.invalidated", target, actor, "high", details, time.Now().UTC()); secErr != nil {
			logs.Warnf("[INITDB] Failed to raise legacy API token notification: %s", secErr.Error())
		}
	}

	// Drop the retired bcrypt token_hash column (dead since the SHA-256 lookup
	// replaced the bcrypt verification path). Idempotent per database/driver.
	if err := DropLegacyAPITokenHashColumn(database, cfg.Driver); err != nil {
		logs.Errorf("[INITDB] Failed to drop the legacy token_hash column: %s", err.Error())
		os.Exit(1)
	}

	if _, err := InitializeDscSettings(database, cfg.Driver); err != nil {
		logs.Errorf("[INITDB] Failed to initialize dsc_settings: %s", err.Error())
		os.Exit(1)
	}

	// On an upgrade (the stored database version is older than the app version),
	// migrate the drift-detection settings from config.json into the database.
	// Values already present in the database are left untouched, so this runs
	// exactly once per deployment and never overrides an operator's DB choice.
	if origDBVersion != "" && versionIsOlder(origDBVersion, buildinfo.Version) && config.Current != nil {
		if err := ImportDriftSettingsFromConfig(database, cfg.Driver, config.Current.DSCPullServer); err != nil {
			logs.Errorf("[INITDB] Failed to migrate drift settings: %s", err.Error())
			os.Exit(1)
		}
	}

	logs.Infof("[INITDB] DB schema checked/created.")
}

// describeLegacyAPITokens builds the target, actor and details fields for the
// api_token.legacy.invalidated security notification from the tokens that the
// migration revoked. target lists the token labels, actor the owning user
// emails, and details enumerates every token with its owner so the operator can
// tell which token belongs to whom.
func describeLegacyAPITokens(n int, affected []LegacyAPIToken) (target, actor, details string) {
	var labels, owners, lines []string
	for _, t := range affected {
		label := t.Label
		if label == "" {
			label = "(unnamed token #" + strconv.FormatInt(t.ID, 10) + ")"
		}
		owner := t.Owner
		if owner == "" {
			owner = "(unknown user #" + strconv.FormatInt(t.UserID, 10) + ")"
		}
		labels = append(labels, label)
		owners = append(owners, owner)
		lines = append(lines, "'"+label+"' owned by "+owner)
	}
	if len(lines) == 0 {
		labels = append(labels, strconv.Itoa(n)+" token(s)")
		owners = append(owners, "unknown")
		lines = append(lines, strconv.Itoa(n)+" legacy API token(s)")
	}
	target = strings.Join(labels, ", ")
	actor = strings.Join(owners, ", ")
	details = strconv.Itoa(n) + " legacy API token(s) invalidated by the upgrade (the bcrypt verification path was retired); create new tokens: " + strings.Join(lines, "; ") + "."
	return target, actor, details
}
