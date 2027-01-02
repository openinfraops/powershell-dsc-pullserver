package main

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/app"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/assets"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/cryptosecret"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/middleware"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/monitor"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/staticassets"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/routes"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/web"
)

// httpServerTimeouts returns the HTTP server timeout durations for a config
// block, applying the sensible defaults when a value is 0 or absent.
//
// Defaults (kept generous for large MOF/module downloads; read_header fixed at
// 10s to guard against slowloris): read=120s, write=180s, idle=120s.
func httpServerTimeouts(cfg config.HTTPConfig) (readHeader, read, write, idle time.Duration) {
	readHeader = time.Duration(cfg.ReadHeaderTimeoutSeconds) * time.Second
	if readHeader <= 0 {
		readHeader = 10 * time.Second
	}
	read = time.Duration(cfg.ReadTimeoutSeconds) * time.Second
	if read <= 0 {
		read = 120 * time.Second
	}
	write = time.Duration(cfg.WriteTimeoutSeconds) * time.Second
	if write <= 0 {
		write = 180 * time.Second
	}
	idle = time.Duration(cfg.IdleTimeoutSeconds) * time.Second
	if idle <= 0 {
		idle = 120 * time.Second
	}
	return readHeader, read, write, idle
}

// configPathFromArgs extracts the value of the --config/-config flag from the
// command line (forms "--config <path>" and "--config=<path>"). If absent,
// returns "".
func configPathFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-config":
			if i+1 < len(args) {
				return args[i+1]
			}
		case strings.HasPrefix(a, "--config="):
			return strings.TrimPrefix(a, "--config=")
		case strings.HasPrefix(a, "-config="):
			return strings.TrimPrefix(a, "-config=")
		}
	}
	return ""
}

// hasSubcommand reports whether the command line contains the given subcommand.
// Leading dashes are ignored (--init-bootstrap-admin and init-bootstrap-admin
// are equivalent) and the value of a --config flag is ignored so it is not
// mistaken for a subcommand.
func hasSubcommand(args []string, cmd string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" || a == "-config" {
			i++ // skip the flag value
			continue
		}
		if strings.HasPrefix(a, "--config=") || strings.HasPrefix(a, "-config=") {
			continue
		}
		if strings.TrimLeft(a, "-") == cmd {
			return true
		}
	}
	return false
}

// runMigrate applies the versioned schema migrations out of band (the `--migrate`
// subcommand). It is the same runner the server invokes at start-up, so the
// manual (MSSQL) path and the automatic path cannot drift (F26/FN3). It loads the
// configuration, opens the database, applies any pending migration and reports
// the versions now recorded as applied.
//
// Two read-only sub-modes are supported next to it (T3):
//   - `migrate --out <file.sql>`: connect read-only and write one SQL file a DBA
//     can play by hand; it modifies nothing in the database.
//   - `migrate --check`: print a read-only readiness report and exit non-zero when
//     a blocker is present.
//
// Without either flag, `migrate` behaves exactly as before (it applies the
// pending migrations).
func runMigrate() int {
	logs.RedirectStdLog()

	appCfg, err := config.LoadAppConfig("config.json")
	if err != nil {
		logs.Errorf("[MIGRATE] Failed to load config: %v", err)
		return 1
	}

	dbCfg := &config.DBConfig{
		Driver:                 appCfg.Database.Driver,
		Server:                 appCfg.Database.Server,
		Port:                   appCfg.Database.Port,
		User:                   appCfg.Database.User,
		Password:               appCfg.Database.Password,
		Database:               appCfg.Database.Database,
		UseEncryption:          appCfg.Database.UseEncryption,
		TrustServerCertificate: appCfg.Database.TrustServerCertificate,
	}
	if dbCfg.Driver == "sqlite" && !filepath.IsAbs(dbCfg.Database) && dbCfg.Database != "" {
		if exePath, exErr := utils.ExePath(); exErr == nil {
			dbCfg.Database = filepath.Join(filepath.Dir(exePath), dbCfg.Database)
		}
	}

	// `--out` never writes to the database, so it opens read-only. `--check` needs
	// a write probe, so it opens read-write (but only issues SELECTs plus a rolled
	// back transaction). The default path opens read-write and applies migrations.
	if out := flagValueFromArgs(os.Args, "out"); out != "" {
		dbConn, err := store.OpenDBReadOnly(dbCfg)
		if err != nil {
			logs.Errorf("[MIGRATE] Failed to open DB read-only: %v", err)
			return 1
		}
		defer dbConn.Close()
		if err := store.WriteMigrationScript(dbConn, appCfg.Database.Driver, out); err != nil {
			logs.Errorf("[MIGRATE] %v", err)
			return 1
		}
		logs.Infof("[MIGRATE] Wrote migration script for a DBA to %s", out)
		return 0
	}

	if hasSubcommand(os.Args, "check") {
		dbConn, err := store.OpenDB(dbCfg)
		if err != nil {
			logs.Errorf("[MIGRATE] Failed to open DB: %v", err)
			return 1
		}
		defer dbConn.Close()
		report, err := store.CheckMigrationReadiness(dbConn, dbCfg)
		if err != nil {
			logs.Errorf("[MIGRATE] %v", err)
			return 1
		}
		fmt.Print(report.String())
		if report.HasBlockers {
			return 1
		}
		return 0
	}

	dbConn, err := store.OpenDB(dbCfg)
	if err != nil {
		logs.Errorf("[MIGRATE] Failed to open DB: %v", err)
		return 1
	}
	defer dbConn.Close()

	if err := store.Migrate(dbConn, appCfg.Database.Driver); err != nil {
		logs.Errorf("[MIGRATE] %v", err)
		return 1
	}

	applied, err := store.AppliedMigrations(dbConn)
	if err != nil {
		logs.Warnf("[MIGRATE] Could not read applied migrations: %v", err)
		applied = nil
	}
	logs.Infof("[MIGRATE] Schema migrations up to date (applied versions: %v)", applied)
	return 0
}

// flagValueFromArgs extracts the value of a `--name` / `-name` flag (forms
// "--name <value>" and "--name=<value>"). If absent, returns "".
func flagValueFromArgs(args []string, name string) string {
	k := "--" + name
	kShort := "-" + name
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == k || a == kShort:
			if i+1 < len(args) {
				return args[i+1]
			}
		case strings.HasPrefix(a, k+"="):
			return strings.TrimPrefix(a, k+"=")
		case strings.HasPrefix(a, kShort+"="):
			return strings.TrimPrefix(a, kShort+"=")
		}
	}
	return ""
}

// resolveCertKeyPath resolves relative certificate/key file paths against the
// directory of the executable, so a Windows service started from System32 still
// finds config.json-adjacent certs. Absolute paths are returned unchanged.
func resolveCertKeyPath(certFile, keyFile string) (string, string) {
	if filepath.IsAbs(certFile) && filepath.IsAbs(keyFile) {
		return certFile, keyFile
	}
	exePath, err := utils.ExePath()
	baseDir := ""
	if err == nil {
		baseDir = filepath.Dir(exePath)
	}
	if !filepath.IsAbs(certFile) {
		certFile = filepath.Join(baseDir, certFile)
	}
	if !filepath.IsAbs(keyFile) {
		keyFile = filepath.Join(baseDir, keyFile)
	}
	return certFile, keyFile
}

// loadRunConfig loads the global configuration (including SAML) and installs it
// as the process-wide AppConfig (F23: pure extraction, no logic change).
func loadRunConfig() *config.AppConfig {
	appCfg, err := config.LoadAppConfig("config.json")
	if err != nil {
		logs.Errorf("[INIT] Failed to load global config: %v", err)
		os.Exit(1)
	}
	config.Current = appCfg
	// OPT4/F25 â€” honor the configured log level (debug/info/warn/error) and
	// format (text/json). The default is info, so the hot per-poll debug lines
	// stay quiet unless an operator opts in via log_level=debug.
	logs.SetupSlog(appCfg.DSCPullServer.LogLevel, appCfg.DSCPullServer.LogFormat)
	return appCfg
}

// validateRunDriver rejects any unsupported database driver before a database is
// opened (OPT3/F22: fail fast, not at connection time).
func validateRunDriver() {
	if err := store.ValidateDatabaseDriver(config.Current.Database.Driver); err != nil {
		logs.Errorf("[INIT] %v", err)
		os.Exit(1)
	}
}

// deriveRunCredKey derives the credential-at-rest encryption key from config.json
// and hands it to the db layer so repository credentials are stored encrypted.
// A missing/invalid key is not fatal here; it only becomes fatal when a
// repository credential actually needs protection.
func deriveRunCredKey() ([]byte, error) {
	credKey, credKeyErr := cryptosecret.DeriveKey(config.Current.DSCPullServer.CredentialEncryptionKey)
	if credKeyErr == nil {
		store.SetCredentialEncryptionKey(credKey)
	}
	return credKey, credKeyErr
}

// applyRunSecurity performs the fail-closed startup security checks (S4) and the
// non-fatal warnings (missing JWT secret, empty registration key, weak secrets).
func applyRunSecurity() {
	// --- Security checks at startup (S4) ---
	// Fail-closed: some configuration combinations are refused at startup
	// (non-zero exit) rather than starting with protection that is not in
	// reality active. They are handled before the simple warnings.
	if fatal := auth.FatalSecurityErrors(config.Current); len(fatal) > 0 {
		for _, f := range fatal {
			logs.Errorf("%s", f)
		}
		os.Exit(1)
	}
	// A missing JWT secret would make web/API authentication non-functional
	// (on-the-fly 500 errors). We warn at boot time.
	if auth.ResolveJWTSecret(config.Current) == "" {
		logs.Warnf("[SECURITY] shared_secret is not set (neither web_ui.shared_secret nor dsc_pullserver.shared_secret). Web/API authentication will fail until a value is configured.")
	}
	// An empty registration key prevents any DSC node from enrolling.
	if strings.TrimSpace(config.Current.DSCPullServer.RegistrationKey) == "" {
		logs.Warnf("[SECURITY] dsc_pullserver.registrationKey is empty. DSC nodes will not be able to register.")
	}
	// Secrets present but too weak (placeholders, too short, low character
	// diversity): we warn at boot time.
	for _, w := range auth.SecurityWarnings(config.Current) {
		logs.Warnf("%s", w)
	}
}

// initRunSaml initializes the SAML Service Provider middleware if SAML is
// enabled. An invalid setting is fatal; an unreachable IdP or a missing file is not,
// because the nodes do not need SAML (see auth.InitSamlMiddleware).
func initRunSaml(ctx context.Context) http.Handler {
	if err := auth.InitSamlMiddleware(ctx, config.Current); err != nil {
		logs.Errorf("[SAML] %v", err)
		os.Exit(1)
	}
	return auth.CurrentSamlMiddleware()
}

// openRunDatabase initializes the database, opens the shared pool, registers it
// process-wide (OPT6/F24) and performs the one-time schema/data normalisation,
// the legacy repository-credential fail-closed checks and the configuration-repo
// settings import.
func openRunDatabase(credKey []byte, credKeyErr error) (*sql.DB, store.ConfigurationRepoSettings) {
	// Automatic database initialization (CREATE IF NOT EXISTS)
	dbCfg := &config.DBConfig{
		Driver:                 config.Current.Database.Driver,
		Server:                 config.Current.Database.Server,
		Port:                   config.Current.Database.Port,
		User:                   config.Current.Database.User,
		Password:               config.Current.Database.Password,
		Database:               config.Current.Database.Database,
		UseEncryption:          config.Current.Database.UseEncryption,
		TrustServerCertificate: config.Current.Database.TrustServerCertificate,
	}
	dbPath := dbCfg.Database
	if dbCfg.Driver == "sqlite" && !filepath.IsAbs(dbPath) {
		exePath, err := utils.ExePath()
		baseDir := ""
		if err == nil {
			baseDir = filepath.Dir(exePath)
			dbCfg.Database = filepath.Join(baseDir, dbPath)
		}
	}
	store.InitDB(dbCfg)
	dbConn, err := store.OpenDB(dbCfg)
	if err != nil {
		logs.Errorf("[INITDB] Failed to open DB: %v", err)
		os.Exit(1)
	}
	// Register the process-wide pool so handlers reuse it instead of opening a
	// new pool per request (Q2). Handlers must never Close() this handle.
	store.SetShared(dbConn)
	// Fail-closed: a legacy repository credential from config.json requires a
	// key to be stored encrypted. Without one we refuse to start rather than
	// write it in plaintext into the database.
	if config.Current.DSCPullServer.LegacyConfigurationRepoPassword != "" && credKeyErr != nil {
		logs.Errorf("[SECURITY] dsc_pullserver.credential_encryption_key is required because a configuration repository password is configured (legacy config). Generate a key with scripts/Generate-CredentialEncryptionKey.ps1 and set it in config.json: %v", credKeyErr)
		os.Exit(1)
	}
	// One-time normalisation: nodes registered before the lowercase-thumbprint
	// change store their certificate_thumbprint in uppercase. Lowercase them so
	// the index-friendly, LOWER()-free lookup matches existing nodes (SQLite is
	// case-sensitive; MSSQL is a harmless no-op given its CI collation).
	if normalized, normErr := store.NormalizeCertificateThumbprints(dbConn, config.Current.Database.Driver); normErr != nil {
		logs.Warnf("[INITDB] Failed to normalize certificate thumbprints: %v", normErr)
	} else if normalized > 0 {
		logs.Infof("[INITDB] Normalized %d certificate thumbprint(s) to lowercase", normalized)
	}
	if cancelledRuns, cancelErr := store.CancelRunningSchedulerTasks(dbConn, config.Current.Database.Driver, time.Now().UTC(), "Cancelled on application startup"); cancelErr != nil {
		logs.Warnf("[SCHEDULER] Failed to cancel stale running tasks on startup: %v", cancelErr)
	} else if cancelledRuns > 0 {
		logs.Infof("[SCHEDULER] Cancelled %d stale running task execution(s) on startup", cancelledRuns)
	}
	repoSettings, err := store.InitializeConfigurationRepoSettings(dbConn, config.Current.Database.Driver, store.ConfigurationRepoSettings{
		Enabled:              config.Current.DSCPullServer.LegacyConfigurationRepoEnabled,
		URL:                  config.Current.DSCPullServer.LegacyConfigurationRepoURL,
		Branch:               config.Current.DSCPullServer.LegacyConfigurationRepoBranch,
		Directory:            config.Current.DSCPullServer.LegacyConfigurationRepoDirectory,
		CompilerScript:       config.Current.DSCPullServer.LegacyConfigurationCompilerScript,
		PowerShellExecutable: config.Current.DSCPullServer.LegacyConfigurationPowerShellExecutable,
		RepositoryUsername:   config.Current.DSCPullServer.LegacyConfigurationRepoUsername,
		RepositoryPassword:   config.Current.DSCPullServer.LegacyConfigurationRepoPassword,
		SyncIntervalMins:     config.Current.DSCPullServer.LegacyConfigurationRepoSyncIntervalMins,
	})
	if err != nil {
		logs.Errorf("[CONFIGURATION REPO] Failed to load database settings: %v", err)
		repoSettings = store.ConfigurationRepoSettings{Branch: "main", Directory: "data/configuration-repository", CompilerScript: "scripts/Compile-Configurations.ps1", PowerShellExecutable: "pwsh", SyncIntervalMins: 60}
	}
	// Apply the same transport boundary to legacy-imported settings: a
	// non-HTTPS repository URL must not be synchronized.
	if legacyURL := config.Current.DSCPullServer.LegacyConfigurationRepoURL; legacyURL != "" {
		if legacyErr := service.ValidateConfigurationRepoURL(legacyURL); legacyErr != nil {
			logs.Errorf("[CONFIGURATION REPO] Rejecting legacy repository URL: %v", legacyErr)
		}
	}

	// One-time credential-at-rest migration / fail-closed check (S4). Any
	// repository credential in the database must be encrypted and decryptable
	// with the configured key. A plaintext credential is encrypted now; a
	// credential that cannot be decrypted (missing or mismatched key, e.g. a
	// rotation not yet applied) aborts startup instead of silently running
	// with a credential we cannot manage.
	if migErr := store.EncryptConfigurationRepoSecret(dbConn, config.Current.Database.Driver, credKey); migErr != nil {
		logs.Errorf("[SECURITY] %v", migErr)
		os.Exit(1)
	}
	return dbConn, repoSettings
}

// startRunScheduledTasks registers then starts the scheduled tasks via the
// registry.
func startRunScheduledTasks(ctx context.Context, dbConn *sql.DB, repoSettings store.ConfigurationRepoSettings) {
	driver := config.Current.Database.Driver
	service.StartScheduledTasks(ctx, dbConn, driver, app.NewSchedulerRecorder(dbConn, driver), app.BuildScheduledTasks(dbConn, repoSettings))
}

// logRunSamlState emits the SAML activation state at boot.
func logRunSamlState() {
	if config.Current.SAML.Enabled {
		if auth.SamlActive() {
			logs.Infof("[SAML] SAML Authentication activated (EntityID: %s)", config.Current.SAML.EntityID)
		} else if sp := auth.CurrentSamlMetadataStatus(config.Current.SAML).SPCertificate; sp.Configured && !sp.Active {
			logs.Warnf("[SAML] SAML Authentication is enabled but not available yet: the SP key and certificate (sp_key_file, sp_cert_file) cannot be loaded")
		} else {
			logs.Warnf("[SAML] SAML Authentication is enabled but not available yet: waiting for the metadata of the IdP")
		}
		if config.Current.SAML.LaxMode {
			logs.Warnf("[SAML][LAX] saml.lax_mode is ENABLED: legacy SAML accounts not yet bound to a stable identity will be auto-bound to the subject of the current assertion at login (audited). This re-opens the low-privilege email-reassignment vector for the switched accounts. Prefer the explicit, audited migrate-saml-account transition; disable lax_mode (default) unless you need the automatic switch.")
		}
	} else {
		logs.Infof("[SAML] SAML Authentication deactivated (local auth)")
	}
}

// warnRunNoUsers guides the operator when the users table is empty: the initial
// admin account is no longer created with a default password (vulnerability C1),
// it must be generated via "init-bootstrap-admin".
func warnRunNoUsers(dbConn *sql.DB) {
	var count int
	err := dbConn.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
	if err == nil && count == 0 {
		exeName := "DSC-Admin-Console.exe"
		if p, pathErr := utils.ExePath(); pathErr == nil {
			exeName = filepath.Base(p)
		}
		logs.Warnf("[INITDB] No user in the database: create the initial admin account via \"%s init-bootstrap-admin\" (random password). The server no longer creates a default admin account.", exeName)
	}
}

// setupRunWebAssets resolves the embedded web UI assets (with an optional
// web_ui.ui_dir overlay) and hands the templates filesystem to the page renderer
// and the web subtree to the static handler + cache-busting indexer.
func setupRunWebAssets() fs.FS {
	assetFS, overrideActive := assets.Overlay(config.Current.WebUI.UIPath)
	templatesFS, err := fs.Sub(assetFS, "templates")
	if err != nil {
		logs.Errorf("[WEB] embedded templates missing: %v", err)
		os.Exit(1)
	}
	web.SetTemplateFS(templatesFS)
	web.SetUIOverrideActive(overrideActive)
	webFS, err := fs.Sub(assetFS, "web")
	if err != nil {
		logs.Errorf("[WEB] embedded web assets missing: %v", err)
		os.Exit(1)
	}
	// Pre-compute the content hash of every file under web/ so the {{asset}}
	// template function can append a cache-busting version to asset URLs and
	// the static handler can serve them immutable. A failure to index the web
	// dir is not fatal: {{asset}} degrades to the plain path and pages still
	// render (non-versioned assets just keep re-validating).
	if initErr := staticassets.Init(webFS); initErr != nil {
		logs.Warnf("[WEB] static assets cache-busting disabled: %v", initErr)
	}
	return webFS
}

// buildRunHandlers builds the DSC and Web/API/GUI muxes and wraps them with the
// security-headers, logging and status-code middlewares. The DSC protocol
// handler is left uncompressed; the web/API handler is gzip-wrapped.
func buildRunHandlers(dbConn *sql.DB, samlMiddleware http.Handler, webFS fs.FS) (http.Handler, http.Handler) {
	// --- DSC mux (MS-DSCPM endpoints) ---
	dscMux := http.NewServeMux()
	routes.RegisterDSCRoutes(dscMux, dbConn)
	// Middleware to log the DSC client certificate
	dscCertLogMiddleware := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				clientCert := r.TLS.PeerCertificates[0]
				h := sha1.New()
				h.Write(clientCert.Raw)
				sha1sum := hex.EncodeToString(h.Sum(nil))
				sha1sumLower := strings.ToLower(sha1sum)
				// Neutralizes control characters (line feeds, tabs...) in the
				// client certificate Subject before writing it to the log, to
				// prevent any log injection.
				subject := logs.SanitizeLogMessage(clientCert.Subject.String())
				logs.Infof("[DSC][TLS] Client certificate received: Subject=%s, Thumbprint=%s", subject, sha1sumLower)
				// Thumbprint verification if client certificate validation is enabled
				// We do NOT perform this check for the DSC registration route (PUT /PSDSCPullServer.svc/{node})
				isRegister := r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/PSDSCPullServer.svc/") && len(strings.Split(r.URL.Path, "/")) == 3
				if config.Current.DSCPullServer.ClientCertValidationEnabled() && !isRegister {
					// Checks the presence of the thumbprint in the database (thumbprints
					// are stored in lowercase, the comparison stays index-friendly).
					registered, err := store.IsCertificateThumbprintRegistered(dbConn, sha1sumLower)
					if err != nil {
						logs.Errorf("[DSC][TLS] Error verifying thumbprint: %v", err)
						http.Error(w, "Internal error verifying certificate", http.StatusInternalServerError)
						return
					}
					if !registered {
						logs.Warnf("[DSC][TLS] Certificate thumbprint not recognized: %s", sha1sumLower)
						http.Error(w, "Certificate unauthorized", http.StatusUnauthorized)
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
	// --- Web/API/GUI mux ---
	webMux := http.NewServeMux()
	routes.RegisterWebRoutes(webMux, dbConn, auth.JwtOrAPITokenAuthMiddleware(dbConn), samlMiddleware, webFS)

	// Add the logging middleware. The category routes each HTTP access line
	// to the dedicated file: the core DSC server (endpoints
	// /PSDSCPullServer.svc/...) to dsc-pull-server-dsc.log, the Web UI/API
	// to dsc-pull-server-ui.log.
	// Security headers (nosniff, X-Frame-Options, minimal CSP, HSTS when
	// the client-facing scheme is HTTPS). See internal/platform/middleware.
	securityHeaders := middleware.SecurityHeaders(config.Current.WebUI.TrustedProxies)

	dscHandler := securityHeaders(logs.LoggingMiddleware(monitor.StatusCodeMiddleware(dscCertLogMiddleware(dscMux)), logs.CategoryDSC))

	// Gzip is the outermost middleware so it wraps the writer that reaches the
	// network: the vendored CSS/JS and the API JSON are transferred compressed
	// instead of in full, which matters most on the first page load. The DSC
	// protocol handler is left uncompressed (binary module downloads and a
	// machine-to-machine client that need not advertise gzip).
	webHandler := middleware.Gzip()(securityHeaders(logs.LoggingMiddleware(monitor.StatusCodeMiddleware(webMux), logs.CategoryUI)))

	return dscHandler, webHandler
}

// startRunServers starts the DSC and WebUI HTTP servers in goroutines and blocks
// until a clean shutdown is triggered (context cancellation or a failed
// listener). Listener errors are reported on a channel instead of os.Exit so a
// clean shutdown (servers, DB pool, log flush) is performed.
func startRunServers(ctx context.Context, dscHandler, webHandler http.Handler) error {
	// The listener goroutines report their errors here instead of calling
	// os.Exit, so they can be propagated and a clean shutdown (servers, DB
	// pool, log flush) is performed. Capacity 2 so each server can emit its
	// error without blocking.
	srvErr := make(chan error, 2)

	// --- HTTP servers with clean shutdown (driven by ctx.Done()) ---
	// Each server is started in a goroutine. Upon receiving a
	// Stop/Shutdown from the Windows service (context cancellation), runApp
	// triggers a graceful Shutdown of both servers then returns, which allows
	// the service layer to finalize the shutdown without killing requests.

	// DSC server (MS-DSCPM endpoints)
	dscReadHeader, dscRead, dscWrite, dscIdle := httpServerTimeouts(config.Current.DSCPullServer)
	dscServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", config.Current.DSCPullServer.Port),
		Handler:           dscHandler,
		ReadHeaderTimeout: dscReadHeader,
		ReadTimeout:       dscRead,
		WriteTimeout:      dscWrite,
		IdleTimeout:       dscIdle,
	}
	if config.Current.DSCPullServer.EnableHTTPS {
		certFile, keyFile := resolveCertKeyPath(config.Current.DSCPullServer.CertFile, config.Current.DSCPullServer.KeyFile)
		// Bypass CA verification: accept any presented client certificate
		tlsConfig := &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		// Checks whether client certificate validation is enabled.
		if config.Current.DSCPullServer.ClientCertValidationEnabled() {
			// Always require a client certificate: the thumbprint middleware
			// (node enrollment) only runs if a certificate is presented.
			// bypass_ca_validation only conditions the CA chain validation,
			// not the requirement of a certificate.
			if config.Current.DSCPullServer.BypassCAValidation {
				// No CA/signature validation: only the certificate thumbprint
				// (node enrollment) matters. DSC model with potentially
				// self-signed certificates.
				tlsConfig.ClientAuth = tls.RequireAnyClientCert
			} else {
				// Validate the chain/signature against the system authority
				// store, in addition to the thumbprint check (enrollment).
				tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
			}
		} else {
			logs.Warnf("[DSC Core Server] Client certificate validation is disabled.")
		}
		dscServer.TLSConfig = tlsConfig
		go func() {
			logs.Infof("[DSC Core Server] DSC Server (HTTPS) on :%d ...", config.Current.DSCPullServer.Port)
			if err := dscServer.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
				logs.Errorf("[DSC Core Server] Error starting HTTPS server: %v", err)
				srvErr <- err
			}
		}()
	} else {
		logs.Warnf("[DSC Core Server] DSC Server is listening in HTTP (no TLS) on :%d ...", config.Current.DSCPullServer.Port)
		go func() {
			if err := dscServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logs.Errorf("[DSC WebUi] Error starting HTTP server: %v", err)
				srvErr <- err
			}
		}()
	}

	// WebUI / API server
	webReadHeader, webRead, webWrite, webIdle := httpServerTimeouts(config.Current.WebUI)
	webServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", config.Current.WebUI.Port),
		Handler:           webHandler,
		ReadHeaderTimeout: webReadHeader,
		ReadTimeout:       webRead,
		WriteTimeout:      webWrite,
		IdleTimeout:       webIdle,
	}
	if config.Current.WebUI.EnableHTTPS {
		certFile, keyFile := resolveCertKeyPath(config.Current.WebUI.CertFile, config.Current.WebUI.KeyFile)
		go func() {
			logs.Infof("[DSC WebUI] UI/API (HTTPS) on :%d ... (UI on /web/)", config.Current.WebUI.Port)
			if err := webServer.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
				logs.Errorf("[DSC WebUI] Error starting HTTPS server: %v", err)
				srvErr <- err
			}
		}()
	} else {
		logs.Warnf("[DSC WebUI] UI/API is listening in HTTP (no TLS) on :%d ... (UI on /web/)", config.Current.WebUI.Port)
		logs.Warnf("[SECURITY] The Web UI / API is served over plain HTTP. Credentials and JWT tokens transit unencrypted. Use HTTPS (enable_https: true) in production.")
		go func() {
			if err := webServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logs.Errorf("[DSC WebUI] Error starting HTTP server: %v", err)
				srvErr <- err
			}
		}()
	}

	// Blocks until shutdown, then gracefully closes both servers.
	return shutdownServers(ctx, srvErr, dscServer, webServer)
}

// runApp is the top-level server runner. It is invoked either by the Windows
// service layer (service.StartWindowsService) or, on other platforms, by the
// signal-driven context in main(). It is decomposed into focused steps (F23:
// pure extraction, no logic change).
func runApp(ctx context.Context) error {
	logs.Infof("[BUILD] %s", buildinfo.Short())

	// Global configuration loading (including SAML)
	appCfg := loadRunConfig()

	// OPT3/F22 â€” only sqlite and mssql are supported; refuse anything else
	// before opening a database (fail fast, not at connection time).
	validateRunDriver()

	// Credential-at-rest encryption: derive the key from config.json and hand
	// it to the db layer so repository credentials are stored encrypted. The
	// key lives outside the database (in config.json, gitignored and written
	// 0600). A missing/invalid key does not fail here: it only becomes fatal
	// when a repository credential actually needs protection.
	credKey, credKeyErr := deriveRunCredKey()

	// Optional syslog output (RFC 5424). Invalid config -> refused startup;
	// disabled by default. Shutdown (normal or via a listener error) drains
	// the queue at the latest via CloseSyslog.
	if err := logs.InitSyslog(appCfg.Syslog); err != nil {
		logs.Errorf("[SYSLOG] %v", err)
		os.Exit(1)
	}
	defer logs.CloseSyslog()

	// Security checks at startup (S4) and the non-fatal warnings.
	applyRunSecurity()

	// SAML Service Provider initialization if enabled
	samlMiddleware := initRunSaml(ctx)

	// Automatic database initialization (CREATE IF NOT EXISTS)
	dbConn, repoSettings := openRunDatabase(credKey, credKeyErr)

	// Registers then starts the scheduled tasks via the registry.
	startRunScheduledTasks(ctx, dbConn, repoSettings)

	logRunSamlState()

	// Checks whether the users table is empty and guides the operator.
	warnRunNoUsers(dbConn)

	// Resolve the web UI assets. They are embedded in the binary; a
	// configured web_ui.ui_dir overlays them for customization. The templates
	// filesystem is handed to the page renderer and the web subtree to the
	// static handler and the cache-busting indexer.
	webFS := setupRunWebAssets()

	// Build the DSC + Web/API/GUI handlers and start the HTTP servers.
	dscHandler, webHandler := buildRunHandlers(dbConn, samlMiddleware, webFS)
	return startRunServers(ctx, dscHandler, webHandler)
}

func main() {

	// Route the standard "log" package through the file logging so that errors
	// (SQL/DB and the like) that previously only appeared on the console are
	// captured in dsc-pull-server-error.log. Done first so even configuration
	// and database startup errors are recorded.
	logs.RedirectStdLog()

	// The configuration file location can be overridden by --config/-config
	// (absolute or relative path) or by the DSC_CONFIG environment variable.
	// Without an override, config.json is resolved next to the executable,
	// independent of the working directory (important for a Windows service
	// started from System32).
	if cfgPath := configPathFromArgs(os.Args); cfgPath != "" {
		config.SetConfigFile(cfgPath)
	}

	// CLI mode: local creation of the initial administrator account, with a
	// random password. Intercepted before the server / service startup.
	if hasSubcommand(os.Args, "init-bootstrap-admin") {
		os.Exit(runInitBootstrapAdmin())
	}

	// CLI mode: generation of the secret-encryption key for configuration
	// secrets (CMS / Protect-CmsMessage for [Encrypted]).
	if hasSubcommand(os.Args, "init-secret-key") {
		os.Exit(app.RunInitSecretKey())
	}

	// CLI mode: rotation of the credential-encryption key. Re-encrypts the
	// configuration-repository credential stored in the database with a new key
	// (the new key is read from config.json, the old key from
	// -old-credential-key / the DSC_CREDENTIAL_KEY_OLD environment variable).
	if hasSubcommand(os.Args, "rotate-credential-key") {
		os.Exit(app.RunRotateCredentialKey())
	}

	// CLI mode: list SAML accounts that are eligible for the explicit federated
	// identity migration (not yet bound to a stable identity). Admin-reviewed,
	// operated offline; it never authorizes a login.
	if hasSubcommand(os.Args, "list-saml-migratable") {
		os.Exit(app.RunListSamlMigratable())
	}

	// CLI mode: seal the explicit migration for ONE SAML account by attaching a
	// verified immutable federated identity (issuer + stable subject). It only
	// ever promotes an account that is not yet bound to a stable identity, so a
	// local account or an already-bound account can never be overwritten.
	if hasSubcommand(os.Args, "migrate-saml-account") {
		os.Exit(app.RunMigrateSamlAccount())
	}

	// CLI mode: apply the versioned schema migrations manually (the SQL Server /
	// MSSQL path in particular, where an operator may prefer to run them out of
	// band). This is the same migration runner the server runs at start-up, so the
	// manual and automatic paths cannot drift (F26/FN3).
	if hasSubcommand(os.Args, "migrate") {
		os.Exit(runMigrate())
	}

	if runtime.GOOS == "windows" {
		err := service.StartWindowsService(runApp)
		if err != nil {
			logs.Errorf("[SERVICE] %v", err)
			os.Exit(1)
		}
	} else {
		// Graceful shutdown on SIGINT/SIGTERM (Docker, systemd, Ctrl-C): the
		// context is cancelled upon receiving the signal, which triggers the
		// clean shutdown path (http.Server.Shutdown + stopping the scheduled
		// workers). Without this, the process is killed without cleanly closing
		// the HTTP servers or letting in-flight requests finish.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runApp(ctx); err != nil {
			logs.Errorf("[APP] %v", err)
			os.Exit(1)
		}
	}
}
