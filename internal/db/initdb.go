package db

import (
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"io/ioutil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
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

// versionIsOlder reports whether a dotted numeric version (e.g. "1.15.1") is
// strictly older than another. Non-numeric components (prerelease suffixes,
// "dev", "none") sort older than any numeric version; a malformed string is
// treated as not older. It is used to detect a database upgrade so the
// config.json -> database drift-settings migration runs once.
func versionIsOlder(dbVersion, appVersion string) bool {
	parse := func(s string) []int {
		parts := strings.SplitN(strings.TrimPrefix(s, "v"), "-", 2)
		nums := strings.Split(parts[0], ".")
		out := make([]int, len(nums))
		for i, n := range nums {
			v, err := strconv.Atoi(n)
			if err != nil {
				return nil
			}
			out[i] = v
		}
		return out
	}
	a, b := parse(dbVersion), parse(appVersion)
	if a == nil || b == nil {
		return false
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// InitDB initializes the database from the SQL schema (CREATE IF NOT EXISTS).
func InitDB(cfg *schema.DBConfig) {
	database, err := OpenDB(cfg)
	if err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to open DB: " + err.Error())
		os.Exit(1)
	}
	defer database.Close()

	// Record the stored database version BEFORE the schema is run: the schema
	// file re-stamps db_version to the current app version on every startup, so
	// reading it afterwards would never reveal that this is an upgrade.
	origDBVersion := readDBVersion(database)

	exeDir, err := utils.ExePath()
	if err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to get executable path: " + err.Error())
		os.Exit(1)
	}
	var schemaFile string
	switch cfg.Driver {
	case "sqlite":
		schemaFile = "schema_sqlite.sql"
	case "mssql", "sqlserver":
		schemaFile = "schema_mssql.sql"
	default:
		schemaFile = "schema_sqlite.sql" // fallback
	}
	schemaPath := filepath.Join(filepath.Dir(exeDir), "db", schemaFile)
	schema, err := ioutil.ReadFile(schemaPath)
	if err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to read " + schemaFile + ": " + err.Error())
		os.Exit(1)
	}

	_, err = database.Exec(string(schema))
	if err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to execute SQL schema: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureAuditSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure audit schema columns/triggers: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureSecurityNotificationsSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure security notifications schema: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureInfraSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure infra schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureAgentSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure agent schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureConfigurationRepoSettingsSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure configuration repo settings schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureDscSettingsSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure dsc_settings schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureAPITokenSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure user_api_tokens schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureRolloutSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure rollout schema columns/tables: " + err.Error())
		os.Exit(1)
	}

	// Complete the API-token migration: revoke any token that still lacks a
	// token_sha256 digest. The legacy bcrypt verification path is retired, so
	// such tokens can never be validated; deactivating them makes the cutover
	// visible and forces the user to create a new token.
	if n, affected, err := RevokeLegacyAPITokens(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to revoke legacy API tokens: " + err.Error())
		os.Exit(1)
	} else if n > 0 {
		logs.WriteLogFile("INFO [INITDB] Revoked " + strconv.Itoa(n) + " legacy API token(s) without a SHA-256 digest (the bcrypt verification path was retired); users must create new tokens.")
		// Surface a reviewable security notification so the operator is warned in
		// the web console that those tokens were invalidated and must be recreated.
		// It identifies each affected token (label) and its owner (user email).
		target, actor, details := describeLegacyAPITokens(n, affected)
		if secErr := InsertOrBumpSecurityNotification(database, cfg.Driver, "api_token.legacy.invalidated", target, actor, "high", details, time.Now().UTC()); secErr != nil {
			logs.WriteLogFile("WARN [INITDB] Failed to raise legacy API token notification: " + secErr.Error())
		}
	}

	// Drop the retired bcrypt token_hash column (dead since the SHA-256 lookup
	// replaced the bcrypt verification path). Idempotent per database/driver.
	if err := DropLegacyAPITokenHashColumn(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to drop the legacy token_hash column: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureSAMLUsersSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure users SAML federation schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureDriftSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure drift schema: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureErrorGroupsSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure error_groups schema columns: " + err.Error())
		os.Exit(1)
	}

	if _, err := InitializeDscSettings(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to initialize dsc_settings: " + err.Error())
		os.Exit(1)
	}

	// On an upgrade (the stored database version is older than the app version),
	// migrate the drift-detection settings from config.json into the database.
	// Values already present in the database are left untouched, so this runs
	// exactly once per deployment and never overrides an operator's DB choice.
	if origDBVersion != "" && versionIsOlder(origDBVersion, buildinfo.Version) && global.AppConfig != nil {
		if err := ImportDriftSettingsFromConfig(database, cfg.Driver, global.AppConfig.DSCPullServer); err != nil {
			logs.WriteLogFile("ERROR [INITDB] Failed to migrate drift settings: " + err.Error())
			os.Exit(1)
		}
	}

	logs.WriteLogFile("INFO [INITDB] DB schema checked/created.")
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
