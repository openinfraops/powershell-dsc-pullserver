package store

import (
	"database/sql"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	_ "github.com/microsoft/go-mssqldb"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/utils"
	_ "modernc.org/sqlite"
)

// InsertAudit inserts an audit entry (generic, without structured before/after
// values). It is a convenience wrapper around InsertAuditBeforeAfter.
func InsertAudit(db *sql.DB, driverName string, userEmail, action, target, details, ip string) error {
	return InsertAuditBeforeAfter(db, driverName, userEmail, action, target, details, "", "", ip)
}

// QueryOptional scans a single-row query, treating only sql.ErrNoRows as "not
// found". Any other error is returned so a caller on a serving path can fail
// closed instead of silently continuing with zero values — which was the fail-open
// pattern of F9 (OPT3/F20). found=false with err=nil means the row is absent
// (e.g. a tag or setting that does not exist yet).
func QueryOptional(row *sql.Row, dest ...any) (found bool, err error) {
	err = row.Scan(dest...)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// InsertAuditIfAbsent inserts an audit entry only if no prior row with the same
// action exists. It is used for "first time" events (e.g. the first SAML login
// accepted with a mutable NameID format) so a recurring condition is audited once
// instead of flooding the audit log. Returns the underlying error on a real
// failure; a missing audit table is surfaced (callers fail closed).
func InsertAuditIfAbsent(db *sql.DB, driverName string, userEmail, action, target, details, ip string) error {
	var existing int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ?`, action).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	return InsertAudit(db, driverName, userEmail, action, target, details, ip)
}

// InsertAuditBeforeAfter inserts an audit entry, optionally with the structured
// before/after value of the changed field (see audit #95 review gap #7). The
// free-text `details` message is always present; before_value/after_value let a
// reviewer see the old vs. new value without parsing details.
func InsertAuditBeforeAfter(db *sql.DB, driverName string, userEmail, action, target, details, before, after, ip string) error {
	var err error
	_, err = db.Exec("INSERT INTO audit (user_email, action, target, details, before_value, after_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		userEmail, action, target, details, before, after, ip, NowValue(driverName))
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
	appCfg, err := config.LoadAppConfig("config.json")
	if err != nil {
		slog.Error(fmt.Sprintf("[ERROR] Could not load app config: %v", err))
		return err
	}
	driverName := appCfg.Database.Driver
	_, err = db.Exec("UPDATE users SET last_logon_date=? WHERE id=?", NowValue(driverName), userId)
	if err != nil {
		return err
	}
	// Audit entry: user login.
	err = InsertAudit(db, driverName, getUserEmail(db, userId), "login", "users", "User login", "")
	if err != nil {
		slog.Error(fmt.Sprintf("[ERROR] Could not insert audit entry: %v", err))
	}
	return err
}

// TouchLastLogon updates last_logon_date without creating an audit entry.
// Useful for token-based auth where this path may be called frequently.
func TouchLastLogon(db *sql.DB, userId interface{}) error {
	appCfg, err := config.LoadAppConfig("config.json")
	if err != nil {
		slog.Error(fmt.Sprintf("[ERROR] Could not load app config: %v", err))
		return err
	}
	_, err = db.Exec("UPDATE users SET last_logon_date=? WHERE id=?", NowValue(appCfg.Database.Driver), userId)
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

// ValidateDatabaseDriver reports an error unless the configured database driver
// is one the server actually supports ("sqlite" or "mssql"/"sqlserver"). The
// mysql/postgres drivers are not in go.mod, so a misconfigured value is refused
// at startup (OPT3/F22) rather than failing later at connection time.
func ValidateDatabaseDriver(driver string) error {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "mssql", "sqlserver":
		return nil
	default:
		return fmt.Errorf("database: unsupported driver %q (must be sqlite or mssql)", driver)
	}
}

func OpenDB(cfg *config.DBConfig) (*sql.DB, error) {
	dsn := cfg.Database
	driver := strings.ToLower(cfg.Driver)
	if driver == "sqlite" && !filepath.IsAbs(dsn) {
		exePath, err := utils.ExePath()
		if err == nil {
			baseDir := filepath.Dir(exePath)
			dsn = filepath.Join(baseDir, dsn)
		}
	}
	if IsMSSQL(driver) {
		dsn = buildMSDSN(cfg)
		return sql.Open(driver, dsn)
	} else if driver == "sqlite" {
		// OPT1/F16 — open SQLite with sane settings, matching what the modernc
		// driver needs for many concurrent writers (every polling node updates
		// last_communication) without "database is locked":
		//   - busy_timeout: serialize writers instead of failing immediately,
		//   - journal_mode(WAL): many readers, one writer,
		//   - synchronous(NORMAL): fast commits that are still consistent on app
		//     crash (WAL), and
		//   - foreign_keys(1): enforce the schema's referential integrity.
		// Transactions take the write lock when they begin (_txlock=immediate). A
		// deferred transaction that reads first and writes later fails at once with
		// "database is locked", whatever the busy_timeout.
		// WAL creates -wal/-shm files next to the database (see doc/webui/storage.md);
		// the database must not live on a network share.
		dsn = "file:" + filepath.ToSlash(dsn) +
			"?_pragma=busy_timeout(5000)" +
			"&_pragma=journal_mode(WAL)" +
			"&_pragma=synchronous(NORMAL)" +
			"&_pragma=foreign_keys(1)" +
			"&_txlock=immediate"
		conn, err := sql.Open(driver, dsn)
		if err != nil {
			return nil, err
		}
		// WAL: many readers, one writer; the busy timeout serializes writers.
		conn.SetMaxOpenConns(8)
		conn.SetMaxIdleConns(8)
		conn.SetConnMaxLifetime(0)
		return conn, nil
	}
	// OPT3/F22 — only sqlite and mssql are supported. The mysql/postgres drivers
	// are not in go.mod (the branches were dead); an unsupported value is refused
	// here so a misconfigured server fails fast instead of opening a driver that
	// is not registered.
	return nil, fmt.Errorf("database: unsupported driver %q (must be sqlite or mssql)", cfg.Driver)
}

// OpenDBReadOnly opens a connection that the caller must never write to. It is
// used by the `migrate --out` path, which inspects the schema and generates a
// migration script without modifying the database. On SQLite the file is opened
// in strict read-only mode (`mode=ro`); on SQL Server the driver has no true
// read-only connection mode, so the same guarantee is enforced by the caller
// (the script generator issues only SELECTs and writes the file, never the
// database).
func OpenDBReadOnly(cfg *config.DBConfig) (*sql.DB, error) {
	driver := strings.ToLower(cfg.Driver)
	if IsMSSQL(driver) {
		dsn := buildMSDSN(cfg)
		return sql.Open(driver, dsn)
	}
	// SQLite read-only: no WAL/journal pragmas (they need write access); just
	// foreign_keys so the read behaves like a normal connection.
	dsn := cfg.Database
	if !filepath.IsAbs(dsn) {
		if exePath, err := utils.ExePath(); err == nil {
			dsn = filepath.Join(filepath.Dir(exePath), dsn)
		}
	}
	dsn = "file:" + filepath.ToSlash(dsn) +
		"?mode=ro" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(1)"
	return sql.Open("sqlite", dsn)
}

// buildMSDSN builds the SQL Server (go-mssqldb) connection string.
//
// Credentials and the database name are percent-encoded so special characters
// (@, :, /, #) cannot break, mis-parse or be injected into the DSN. Encryption
// is forced on by default (encrypt=true, trustservercertificate=false) so
// database traffic beyond the login packet is encrypted and the server
// certificate is validated; both are configurable via UseEncryption and
// TrustServerCertificate (GHSA-gp9p-6g5c-cfw7).
func buildMSDSN(cfg *config.DBConfig) string {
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
