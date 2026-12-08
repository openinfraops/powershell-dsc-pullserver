package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	_ "github.com/microsoft/go-mssqldb"
	"github.com/openinfraops/powershell-dsc-pullserver/internal"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"log"
	_ "modernc.org/sqlite"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// InsertAudit inserts an audit entry (generic, without structured before/after
// values). It is a convenience wrapper around InsertAuditBeforeAfter.
func InsertAudit(db *sql.DB, driverName string, userEmail, action, target, details, ip string) error {
	return InsertAuditBeforeAfter(db, driverName, userEmail, action, target, details, "", "", ip)
}

// InsertAuditBeforeAfter inserts an audit entry, optionally with the structured
// before/after value of the changed field (see audit #95 review gap #7). The
// free-text `details` message is always present; before_value/after_value let a
// reviewer see the old vs. new value without parsing details.
func InsertAuditBeforeAfter(db *sql.DB, driverName string, userEmail, action, target, details, before, after, ip string) error {
	var err error
	if driverName == "mssql" || driverName == "sqlserver" {
		_, err = db.Exec("INSERT INTO audit (user_email, action, target, details, before_value, after_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, "+NowExpr(driverName)+")",
			userEmail, action, target, details, before, after, ip)
	} else {
		_, err = db.Exec("INSERT INTO audit (user_email, action, target, details, before_value, after_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			userEmail, action, target, details, before, after, ip, time.Now().Format("2006-01-02 15:04:05"))
	}
	// Forwards the audit event to syslog (if enabled) as a separate
	// stream, regardless of the result of the database write.
	logs.WriteAudit(userEmail, action, target, details, ip)
	// Materialize a reviewable security notification for sensitive actions
	// (best-effort; never breaks the audit write). Only when the audit row was
	// actually persisted.
	if err == nil {
		maybeGenerateSecurityNotification(db, driverName, userEmail, action, target, details)
	}
	return err
}

func UpdateLastLogon(db *sql.DB, userId interface{}) error {

	// Determines the driver type via LoadAppConfig.
	appCfg, err := internal.LoadAppConfig("config.json")
	if err != nil {
		log.Printf("[ERROR] Could not load app config: %v", err)
		return err
	}
	driverName := appCfg.Database.Driver
	if driverName == "mssql" || driverName == "sqlserver" {
		_, err = db.Exec("UPDATE users SET last_logon_date="+NowExpr(driverName)+" WHERE id=?", userId)
	} else {
		_, err = db.Exec("UPDATE users SET last_logon_date=? WHERE id=?", time.Now().Format("2006-01-02 15:04:05"), userId)
	}
	if err != nil {
		return err
	}
	// Audit entry: user login.
	err = InsertAudit(db, driverName, getUserEmail(db, userId), "login", "users", "User login", "")
	if err != nil {
		log.Printf("[ERROR] Could not insert audit entry: %v", err)
	}
	return err
}

// TouchLastLogon updates last_logon_date without creating an audit entry.
// Useful for token-based auth where this path may be called frequently.
func TouchLastLogon(db *sql.DB, userId interface{}) error {
	appCfg, err := internal.LoadAppConfig("config.json")
	if err != nil {
		log.Printf("[ERROR] Could not load app config: %v", err)
		return err
	}
	driverName := appCfg.Database.Driver
	if driverName == "mssql" || driverName == "sqlserver" {
		_, err = db.Exec("UPDATE users SET last_logon_date="+NowExpr(driverName)+" WHERE id=?", userId)
	} else {
		_, err = db.Exec("UPDATE users SET last_logon_date=? WHERE id=?", time.Now().Format("2006-01-02 15:04:05"), userId)
	}
	return err
}

// Gets the user's email by their id.
func getUserEmail(db *sql.DB, userId interface{}) string {
	var email string
	err := db.QueryRow("SELECT email FROM users WHERE id=?", userId).Scan(&email)
	if err != nil {
		return ""
	}
	return email
}

func UpdateRole(db *sql.DB, userId interface{}, role string) error {
	_, err := db.Exec("UPDATE users SET role=? WHERE id=?", role, userId)
	return err
}

func LoadDBConfig(path string) (*schema.DBConfig, error) {
	var absPath string
	if filepath.IsAbs(path) {
		absPath = path
	} else {
		exeDir, err := utils.ExePath()
		if err != nil {
			return nil, err
		}
		absPath = filepath.Join(filepath.Dir(exeDir), path)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var raw map[string]interface{}
	if err := json.NewDecoder(f).Decode(&raw); err != nil {
		return nil, err
	}
	dbRaw, ok := raw["database"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("database config not found or invalid format")
	}
	cfg := &schema.DBConfig{}
	if v, ok := dbRaw["driver"].(string); ok {
		cfg.Driver = v
	}
	if v, ok := dbRaw["server"].(string); ok {
		cfg.Server = v
	}
	if v, ok := dbRaw["port"].(float64); ok {
		cfg.Port = int(v)
	}
	if v, ok := dbRaw["user"].(string); ok {
		cfg.User = v
	}
	if v, ok := dbRaw["password"].(string); ok {
		cfg.Password = v
	}
	if v, ok := dbRaw["name"].(string); ok {
		cfg.Database = v
	}
	if v, ok := dbRaw["use_encryption"].(bool); ok {
		b := v
		cfg.UseEncryption = &b
	}
	if v, ok := dbRaw["trust_server_certificate"].(bool); ok {
		cfg.TrustServerCertificate = v
	}
	return cfg, nil
}

func OpenDB(cfg *schema.DBConfig) (*sql.DB, error) {
	dsn := cfg.Database
	if cfg.Driver == "sqlite" && !filepath.IsAbs(dsn) {
		exePath, err := utils.ExePath()
		if err == nil {
			baseDir := filepath.Dir(exePath)
			dsn = filepath.Join(baseDir, dsn)
		}
	}
	if cfg.Driver == "mysql" {
		dsn = fmt.Sprintf("%s:%s@tcp(%s:%d)/%s", cfg.User, cfg.Password, cfg.Server, cfg.Port, cfg.Database)
	} else if cfg.Driver == "postgres" {
		dsn = fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable", cfg.User, cfg.Password, cfg.Server, cfg.Port, cfg.Database)
	} else if cfg.Driver == "mssql" || cfg.Driver == "sqlserver" {
		dsn = buildMSDSN(cfg)
	}
	return sql.Open(cfg.Driver, dsn)
}

// buildMSDSN builds the SQL Server (go-mssqldb) connection string.
//
// Credentials and the database name are percent-encoded so special characters
// (@, :, /, #) cannot break, mis-parse or be injected into the DSN. Encryption
// is forced on by default (encrypt=true, trustservercertificate=false) so
// database traffic beyond the login packet is encrypted and the server
// certificate is validated; both are configurable via UseEncryption and
// TrustServerCertificate (GHSA-gp9p-6g5c-cfw7).
func buildMSDSN(cfg *schema.DBConfig) string {
	q := url.Values{}
	if cfg.Database != "" {
		q.Set("database", cfg.Database)
	}
	if cfg.UseEncryptionEnabled() {
		q.Set("encrypt", "true")
	} else {
		// Explicit opt-out: use the driver's "disable" value so no TLS is set up
		// at all (encrypt=false still populates a TLS config).
		q.Set("encrypt", "disable")
	}
	q.Set("trustservercertificate", strconv.FormatBool(cfg.TrustServerCertificate))

	u := &url.URL{
		Scheme:   "sqlserver",
		User:     url.UserPassword(cfg.User, cfg.Password),
		Host:     net.JoinHostPort(cfg.Server, strconv.Itoa(cfg.Port)),
		RawQuery: q.Encode(),
	}
	return u.String()
}

// shared is the process-wide connection pool created once at startup.
//
// Handlers must reuse this pool via Shared() instead of opening a brand new pool
// per request through OpenDB (which would exhaust connections and file handles).
var shared *sql.DB

// SetShared registers the process-wide connection pool. It must be called once
// during startup, before any handler runs. bootstrap_admin.go opens and closes
// its own dedicated connection and must NOT call this.
func SetShared(dbConn *sql.DB) { shared = dbConn }

// Shared returns the process-wide connection pool registered by SetShared.
//
// The returned handle is owned by the process and must never be closed by a
// handler: closing it would invalidate the shared pool for every subsequent
// request.
func Shared() *sql.DB { return shared }
