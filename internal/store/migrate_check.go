package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

// This file implements `go-dsc-pull migrate --check`: a read-only readiness
// report that an operator runs BEFORE handing a migration script to a DBA (or
// before letting the application account run `migrate`). It prints the checks and
// exits non-zero when a blocker is present, so an upgrade can be validated without
// touching the database.

// MigrationCheckReport is the result of a `--check` run. It groups each check into
// a blocker (exit non-zero), a warning (operator attention) or an informational
// count. It is rendered by String().
type MigrationCheckReport struct {
	Driver             string
	SourceVersion      string
	SourceSupported    bool
	Collisions         []string // blocker: agent_id values differing only by case
	NonCanonical       []string // info: migrate will canonicalise these
	InvalidNodeNames   []string // warning
	NameRuleCount      int      // info: group_rules with match_on='name' (become 'both')
	SamlMutable        int      // info: saml_allow_mutable_nameid will be set to 1
	TaglessNodes       int      // info: quarantined when quarantine_enabled on
	WriteAccess        bool
	WriteNote          string
	DiskFreeBytes      uint64
	DiskFreeOK         bool     // only meaningful for SQLite
	DateFormatWarnings []string // warning (SQL Server)
	AppliedVersions    []int
	PendingVersions    []int
	RewriteError       string // blocker: the agent_id rewrite of 0002 would fail
	HasBlockers        bool
}

// String renders the report as a human-readable block. Blockers are called out
// first so an operator sees at a glance whether the upgrade can proceed.
func (r *MigrationCheckReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Migration readiness check (driver: %s)\n", r.Driver)
	fmt.Fprintf(&b, "  Source version : %s (%s)\n", r.SourceVersion, supportedText(r.SourceSupported))
	fmt.Fprintf(&b, "  Applied        : %s\n", versionList(r.AppliedVersions))
	fmt.Fprintf(&b, "  Pending        : %s\n", versionList(r.PendingVersions))
	fmt.Fprintf(&b, "  Write access   : %s (%s)\n", yesNo(r.WriteAccess), r.WriteNote)
	if r.DiskFreeOK {
		fmt.Fprintf(&b, "  Disk free      : %s\n", bytesHuman(r.DiskFreeBytes))
	}
	if len(r.Collisions) > 0 {
		fmt.Fprintf(&b, "  BLOCKER        : agent_id values differ only by case: %s\n", strings.Join(r.Collisions, ", "))
	}
	if len(r.NonCanonical) > 0 {
		fmt.Fprintf(&b, "  INFO           : %d agent_id value(s) not canonical (e.g. %s); `go-dsc-pull migrate` will canonicalise them\n", len(r.NonCanonical), r.NonCanonical[0])
	}
	if r.RewriteError != "" {
		fmt.Fprintf(&b, "  BLOCKER        : rewriting the agent_id values would fail: %s\n", r.RewriteError)
	}
	if len(r.InvalidNodeNames) > 0 {
		fmt.Fprintf(&b, "  WARNING        : %d node name(s) fail ValidNodeName (e.g. %q)\n", len(r.InvalidNodeNames), r.InvalidNodeNames[0])
	}
	if r.NameRuleCount > 0 {
		fmt.Fprintf(&b, "  INFO           : %d group rule(s) use match_on='name' (they become 'both')\n", r.NameRuleCount)
	}
	if r.SamlMutable > 0 {
		fmt.Fprintf(&b, "  INFO           : %d SAML binding(s) use emailAddress/unspecified/empty NameID (saml_allow_mutable_nameid will be set to 1)\n", r.SamlMutable)
	}
	if r.TaglessNodes > 0 {
		fmt.Fprintf(&b, "  INFO           : %d node(s) have no tag (quarantined when quarantine_enabled is on)\n", r.TaglessNodes)
	}
	for _, w := range r.DateFormatWarnings {
		fmt.Fprintf(&b, "  WARNING        : %s\n", w)
	}
	if r.HasBlockers {
		fmt.Fprintf(&b, "  RESULT         : FAIL — resolve the blocker(s) before upgrading.\n")
	} else {
		fmt.Fprintf(&b, "  RESULT         : OK — ready to upgrade.\n")
	}
	return b.String()
}

// CheckMigrationReadiness runs the read-only readiness checks against an open
// database. It issues only SELECTs plus rolled-back writes (a probe that confirms
// write/DDL rights, and a trial of the agent_id rewrite) and so leaves the database untouched. dbCfg is used to resolve
// the SQLite file path for the free-disk-space check (it is ignored for SQL Server).
func CheckMigrationReadiness(database *sql.DB, dbCfg *config.DBConfig) (*MigrationCheckReport, error) {
	drv := normalizeDriver(dbCfg.Driver)
	report := &MigrationCheckReport{Driver: drv, SourceVersion: readDBVersion(database)}
	if report.SourceVersion == "" {
		report.SourceVersion = "(none)"
		report.SourceSupported = true // a fresh install is always supported
	} else {
		report.SourceSupported = !versionIsOlder(report.SourceVersion, MinSupportedSourceVersion)
	}

	ms, err := loadMigrations(drv)
	if err != nil {
		return nil, err
	}
	applied, err := effectiveApplied(database, drv, ms)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if _, ok := applied[m.Version]; ok {
			report.AppliedVersions = append(report.AppliedVersions, m.Version)
		} else {
			report.PendingVersions = append(report.PendingVersions, m.Version)
		}
	}
	sort.Ints(report.AppliedVersions)
	sort.Ints(report.PendingVersions)

	report.Collisions, report.NonCanonical, err = agentIDBlockers(database, drv)
	if err != nil {
		return nil, err
	}

	report.InvalidNodeNames = invalidNodeNames(database, drv)
	report.NameRuleCount = nameMatchRuleCount(database, drv)
	report.SamlMutable = samlMutableBindingCount(database, drv)
	report.TaglessNodes = taglessNodeCount(database, drv)
	if IsMSSQL(drv) {
		report.DateFormatWarnings = mssqlDateFormatWarnings(database)
	} else {
		path := sqliteFilePath(dbCfg)
		if free, err := freeDiskSpace(path); err == nil {
			report.DiskFreeBytes = free
			report.DiskFreeOK = true
		}
	}

	report.WriteAccess, report.WriteNote = checkWriteAccess(database)

	report.RewriteError = agentIDRewriteError(database, drv, report)

	report.HasBlockers = !report.SourceSupported || len(report.Collisions) > 0 || report.RewriteError != ""
	return report, nil
}

// agentIDRewriteError tries the agent_id rewrite of migration 0002 in a
// transaction that is rolled back, and returns why it would fail ("" when it
// would succeed, or when there is nothing to rewrite).
func agentIDRewriteError(database *sql.DB, drv string, r *MigrationCheckReport) string {
	if len(r.NonCanonical) == 0 || len(r.Collisions) > 0 || !r.WriteAccess {
		return ""
	}
	if err := canonicaliseAgentIDs(database, drv, false); err != nil {
		return err.Error()
	}
	return ""
}

// invalidNodeNames returns node names that fail service.ValidNodeName (a warning:
// such names are refused at the boundary, so they may be silently excluded from
// compile/registration rather than blocking the upgrade).
func invalidNodeNames(database *sql.DB, drv string) []string {
	if !tableExists(database, drv, "agents") {
		return nil
	}
	rows, err := database.Query(`SELECT node_name FROM agents`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name sql.NullString
		if err := rows.Scan(&name); err != nil {
			continue
		}
		if name.Valid && name.String != "" && !service.ValidNodeName(name.String) {
			out = append(out, name.String)
		}
	}
	sort.Strings(out)
	return out
}

// nameMatchRuleCount returns the number of group_rules with match_on='name' (the
// migration converts them to 'both').
func nameMatchRuleCount(database *sql.DB, drv string) int {
	if !tableExists(database, drv, "group_rules") {
		return 0
	}
	var n int
	if _, err := QueryOptional(database.QueryRow(`SELECT COUNT(*) FROM group_rules WHERE match_on = 'name'`), &n); err != nil {
		return 0
	}
	return n
}

// samlMutableBindingCount returns the number of SAML bindings whose NameID format
// is emailAddress, unspecified or empty — the ones that cause the migration to set
// saml_allow_mutable_nameid = 1 (matching the migration's own criteria).
func samlMutableBindingCount(database *sql.DB, drv string) int {
	if !tableExists(database, drv, "users") {
		return 0
	}
	var n int
	if _, err := QueryOptional(database.QueryRow(`SELECT COUNT(*) FROM users WHERE source = 'saml' AND saml_subject IS NOT NULL AND (saml_subject_format IS NULL OR saml_subject_format = '' OR LOWER(saml_subject_format) IN ('urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress','urn:oasis:names:tc:saml:1.1:nameid-format:unspecified','urn:oasis:names:tc:saml:2.0:nameid-format:emailaddress','urn:oasis:names:tc:saml:2.0:nameid-format:unspecified'))`), &n); err != nil {
		return 0
	}
	return n
}

// taglessNodeCount returns the number of agents with no row in agent_tags (they
// are quarantined when quarantine_enabled is on).
func taglessNodeCount(database *sql.DB, drv string) int {
	if !tableExists(database, drv, "agents") || !tableExists(database, drv, "agent_tags") {
		return 0
	}
	var n int
	if _, err := QueryOptional(database.QueryRow(`SELECT COUNT(*) FROM agents a WHERE NOT EXISTS (SELECT 1 FROM agent_tags t WHERE t.agent_id = a.agent_id)`), &n); err != nil {
		return 0
	}
	return n
}

// mssqlDateFormatWarnings warns when the language of the login puts the day before the
// month (dmy, as in French). SQL Server then reads '2026-03-05' as 3 May in a DATETIME. The
// server and its migrations do not depend on it, but the scripts of a DBA can.
func mssqlDateFormatWarnings(database *sql.DB) []string {
	var format, language string
	if err := database.QueryRow(`SELECT date_format, language FROM sys.dm_exec_sessions WHERE session_id = @@SPID`).Scan(&format, &language); err != nil {
		return []string{"the date format of the login could not be read: " + err.Error()}
	}
	if strings.Index(format, "d") > strings.Index(format, "m") {
		return nil
	}
	return []string{fmt.Sprintf("the login language is %s (date format %s): in your own SQL scripts, write a date as 'YYYYMMDD', because 'YYYY-MM-DD' is read with the day and the month swapped", language, format)}
}

// checkWriteAccess probes write/DDL rights with a rolled-back transaction so the
// database is left untouched. It creates a throwaway table (which requires write
// AND DDL rights) and rolls it back.
func checkWriteAccess(database *sql.DB) (writable bool, note string) {
	probe := fmt.Sprintf("__migrate_write_probe_%d", time.Now().UnixNano())
	tx, err := database.Begin()
	if err != nil {
		return false, "cannot begin a transaction: " + err.Error()
	}
	_, err = tx.Exec(`CREATE TABLE ` + probe + ` (id INT)`)
	if err != nil {
		_ = tx.Rollback()
		return false, "cannot create a table (write/DDL rights?): " + err.Error()
	}
	if err := tx.Rollback(); err != nil {
		return true, "write OK"
	}
	return true, "write OK"
}

// sqliteFilePath resolves the SQLite database file path the way OpenDB does, so
// the free-disk-space check targets the real file. It returns "" for SQL Server.
func sqliteFilePath(cfg *config.DBConfig) string {
	if IsMSSQL(cfg.Driver) {
		return ""
	}
	dsn := cfg.Database
	if !filepath.IsAbs(dsn) {
		if exePath, err := utils.ExePath(); err == nil {
			dsn = filepath.Join(filepath.Dir(exePath), dsn)
		}
	}
	return dsn
}

func supportedText(ok bool) string {
	if ok {
		return "supported"
	}
	return "UNSUPPORTED (older than " + MinSupportedSourceVersion + ")"
}

func versionList(vs []int) string {
	if len(vs) == 0 {
		return "(none)"
	}
	parts := make([]string, 0, len(vs))
	for _, v := range vs {
		parts = append(parts, fmt.Sprintf("%04d", v))
	}
	return strings.Join(parts, ", ")
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// bytesHuman renders a byte count in a compact human-readable form.
func bytesHuman(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
