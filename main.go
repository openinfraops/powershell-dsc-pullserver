package main

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/internal"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/cryptosecret"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/middleware"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/monitor"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/routes"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/staticassets"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// httpServerTimeouts returns the HTTP server timeout durations for a config
// block, applying the sensible defaults when a value is 0 or absent.
//
// Defaults (kept generous for large MOF/module downloads; read_header fixed at
// 10s to guard against slowloris): read=120s, write=180s, idle=120s.
func httpServerTimeouts(cfg schema.HTTPConfig) (readHeader, read, write, idle time.Duration) {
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
		internal.SetConfigFile(cfgPath)
	}

	// CLI mode: local creation of the initial administrator account, with a
	// random password. Intercepted before the server / service startup.
	if hasSubcommand(os.Args, "init-bootstrap-admin") {
		os.Exit(runInitBootstrapAdmin())
	}

	// CLI mode: generation of the secret-encryption key for configuration
	// secrets (CMS / Protect-CmsMessage for [Encrypted]).
	if hasSubcommand(os.Args, "init-secret-key") {
		os.Exit(runInitSecretKey())
	}

	// CLI mode: rotation of the credential-encryption key. Re-encrypts the
	// configuration-repository credential stored in the database with a new key
	// (the new key is read from config.json, the old key from
	// -old-credential-key / the DSC_CREDENTIAL_KEY_OLD environment variable).
	if hasSubcommand(os.Args, "rotate-credential-key") {
		os.Exit(runRotateCredentialKey())
	}

	// CLI mode: list SAML accounts that are eligible for the explicit federated
	// identity migration (not yet bound to a stable identity). Admin-reviewed,
	// operated offline; it never authorizes a login.
	if hasSubcommand(os.Args, "list-saml-migratable") {
		os.Exit(runListSamlMigratable())
	}

	// CLI mode: seal the explicit migration for ONE SAML account by attaching a
	// verified immutable federated identity (issuer + stable subject). It only
	// ever promotes an account that is not yet bound to a stable identity, so a
	// local account or an already-bound account can never be overwritten.
	if hasSubcommand(os.Args, "migrate-saml-account") {
		os.Exit(runMigrateSamlAccount())
	}

	runApp := func(ctx context.Context) error {
		logs.WriteLogFile(fmt.Sprintf("INFO [BUILD] %s", buildinfo.Short()))
		// Dynamically resolves the cert/key paths if necessary
		resolveCertKeyPath := func(certFile, keyFile string) (string, string) {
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

		// Global configuration loading (including SAML)
		appCfg, err := internal.LoadAppConfig("config.json")
		if err != nil {
			logs.WriteLogFile(fmt.Sprintf("ERROR [INIT] Failed to load global config: %v", err))
			os.Exit(1)
		}
		global.AppConfig = appCfg

		// Credential-at-rest encryption: derive the key from config.json and hand
		// it to the db layer so repository credentials are stored encrypted. The
		// key lives outside the database (in config.json, gitignored and written
		// 0600). A missing/invalid key does not fail here: it only becomes fatal
		// when a repository credential actually needs protection.
		credKey, credKeyErr := cryptosecret.DeriveKey(global.AppConfig.DSCPullServer.CredentialEncryptionKey)
		if credKeyErr == nil {
			db.SetCredentialEncryptionKey(credKey)
		}

		// Optional syslog output (RFC 5424). Invalid config -> refused startup;
		// disabled by default. Shutdown (normal or via a listener error) drains
		// the queue at the latest via CloseSyslog.
		if err := logs.InitSyslog(global.AppConfig.Syslog); err != nil {
			logs.WriteLogFile(fmt.Sprintf("ERROR [SYSLOG] %v", err))
			os.Exit(1)
		}
		defer logs.CloseSyslog()

		// --- Security checks at startup (S4) ---
		// Fail-closed: some configuration combinations are refused at startup
		// (non-zero exit) rather than starting with protection that is not in
		// reality active. They are handled before the simple warnings.
		if fatal := auth.FatalSecurityErrors(global.AppConfig); len(fatal) > 0 {
			for _, f := range fatal {
				logs.WriteLogFile(f)
			}
			os.Exit(1)
		}
		// A missing JWT secret would make web/API authentication non-functional
		// (on-the-fly 500 errors). We warn at boot time.
		if auth.ResolveJWTSecret(global.AppConfig) == "" {
			logs.WriteLogFile("WARN [SECURITY] shared_secret is not set (neither web_ui.shared_secret nor dsc_pullserver.shared_secret). Web/API authentication will fail until a value is configured.")
		}
		// An empty registration key prevents any DSC node from enrolling.
		if strings.TrimSpace(global.AppConfig.DSCPullServer.RegistrationKey) == "" {
			logs.WriteLogFile("WARN [SECURITY] dsc_pullserver.registrationKey is empty. DSC nodes will not be able to register.")
		}
		// Secrets present but too weak (placeholders, too short, low character
		// diversity): we warn at boot time.
		for _, w := range auth.SecurityWarnings(global.AppConfig) {
			logs.WriteLogFile(w)
		}

		// SAML Service Provider initialization if enabled
		samlMiddleware, err := auth.InitSamlMiddleware(global.AppConfig)
		if err != nil {
			logs.WriteLogFile(fmt.Sprintf("ERROR [SAML] %v", err))
			os.Exit(1)
		}

		// Automatic database initialization (CREATE IF NOT EXISTS)
		dbCfg := &schema.DBConfig{
			Driver:                 global.AppConfig.Database.Driver,
			Server:                 global.AppConfig.Database.Server,
			Port:                   global.AppConfig.Database.Port,
			User:                   global.AppConfig.Database.User,
			Password:               global.AppConfig.Database.Password,
			Database:               global.AppConfig.Database.Database,
			UseEncryption:          global.AppConfig.Database.UseEncryption,
			TrustServerCertificate: global.AppConfig.Database.TrustServerCertificate,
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
		db.InitDB(dbCfg)
		dbConn, err := db.OpenDB(dbCfg)
		if err != nil {
			logs.WriteLogFile(fmt.Sprintf("ERROR [INITDB] Failed to open DB: %v", err))
			os.Exit(1)
		}
		// Register the process-wide pool so handlers reuse it instead of opening a
		// new pool per request (Q2). Handlers must never Close() this handle.
		db.SetShared(dbConn)
		// Fail-closed: a legacy repository credential from config.json requires a
		// key to be stored encrypted. Without one we refuse to start rather than
		// write it in plaintext into the database.
		if global.AppConfig.DSCPullServer.LegacyConfigurationRepoPassword != "" && credKeyErr != nil {
			logs.WriteLogFile(fmt.Sprintf("ERROR [SECURITY] dsc_pullserver.credential_encryption_key is required because a configuration repository password is configured (legacy config). Generate a key with scripts/Generate-CredentialEncryptionKey.ps1 and set it in config.json: %v", credKeyErr))
			os.Exit(1)
		}
		// One-time normalisation: nodes registered before the lowercase-thumbprint
		// change store their certificate_thumbprint in uppercase. Lowercase them so
		// the index-friendly, LOWER()-free lookup matches existing nodes (SQLite is
		// case-sensitive; MSSQL is a harmless no-op given its CI collation).
		if normalized, normErr := db.NormalizeCertificateThumbprints(dbConn, global.AppConfig.Database.Driver); normErr != nil {
			logs.WriteLogFile(fmt.Sprintf("WARN [INITDB] Failed to normalize certificate thumbprints: %v", normErr))
		} else if normalized > 0 {
			logs.WriteLogFile(fmt.Sprintf("INFO [INITDB] Normalized %d certificate thumbprint(s) to lowercase", normalized))
		}
		if cancelledRuns, cancelErr := db.CancelRunningSchedulerTasks(dbConn, global.AppConfig.Database.Driver, time.Now().UTC(), "Cancelled on application startup"); cancelErr != nil {
			logs.WriteLogFile(fmt.Sprintf("WARN [SCHEDULER] Failed to cancel stale running tasks on startup: %v", cancelErr))
		} else if cancelledRuns > 0 {
			logs.WriteLogFile(fmt.Sprintf("INFO [SCHEDULER] Cancelled %d stale running task execution(s) on startup", cancelledRuns))
		}
		repoSettings, err := db.InitializeConfigurationRepoSettings(dbConn, global.AppConfig.Database.Driver, db.ConfigurationRepoSettings{
			Enabled:              global.AppConfig.DSCPullServer.LegacyConfigurationRepoEnabled,
			URL:                  global.AppConfig.DSCPullServer.LegacyConfigurationRepoURL,
			Branch:               global.AppConfig.DSCPullServer.LegacyConfigurationRepoBranch,
			Directory:            global.AppConfig.DSCPullServer.LegacyConfigurationRepoDirectory,
			CompilerScript:       global.AppConfig.DSCPullServer.LegacyConfigurationCompilerScript,
			PowerShellExecutable: global.AppConfig.DSCPullServer.LegacyConfigurationPowerShellExecutable,
			RepositoryUsername:   global.AppConfig.DSCPullServer.LegacyConfigurationRepoUsername,
			RepositoryPassword:   global.AppConfig.DSCPullServer.LegacyConfigurationRepoPassword,
			SyncIntervalMins:     global.AppConfig.DSCPullServer.LegacyConfigurationRepoSyncIntervalMins,
		})
		if err != nil {
			logs.WriteLogFile(fmt.Sprintf("ERROR [CONFIGURATION REPO] Failed to load database settings: %v", err))
			repoSettings = db.ConfigurationRepoSettings{Branch: "main", Directory: "data/configuration-repository", CompilerScript: "scripts/Compile-Configurations.ps1", PowerShellExecutable: "pwsh", SyncIntervalMins: 60}
		}
		// Apply the same transport boundary to legacy-imported settings: a
		// non-HTTPS repository URL must not be synchronized.
		if legacyURL := global.AppConfig.DSCPullServer.LegacyConfigurationRepoURL; legacyURL != "" {
			if legacyErr := service.ValidateConfigurationRepoURL(legacyURL); legacyErr != nil {
				logs.WriteLogFile(fmt.Sprintf("ERROR [CONFIGURATION REPO] Rejecting legacy repository URL: %v", legacyErr))
			}
		}

		// One-time credential-at-rest migration / fail-closed check (S4). Any
		// repository credential in the database must be encrypted and decryptable
		// with the configured key. A plaintext credential is encrypted now; a
		// credential that cannot be decrypted (missing or mismatched key, e.g. a
		// rotation not yet applied) aborts startup instead of silently running
		// with a credential we cannot manage.
		if migErr := db.EncryptConfigurationRepoSecret(dbConn, global.AppConfig.Database.Driver, credKey); migErr != nil {
			logs.WriteLogFile(fmt.Sprintf("ERROR [SECURITY] %v", migErr))
			os.Exit(1)
		}

		// Registers then starts the scheduled tasks via the registry.
		driver := global.AppConfig.Database.Driver
		service.StartScheduledTasks(ctx, dbConn, driver, schedulerRecorder{dbConn: dbConn, driver: driver}, buildScheduledTasks(dbConn, repoSettings))

		if global.AppConfig.SAML.Enabled {
			logs.WriteLogFile(fmt.Sprintf("INFO [SAML] SAML Authentication activated (EntityID: %s)", global.AppConfig.SAML.EntityID))
			if global.AppConfig.SAML.LaxMode {
				logs.WriteLogFile("WARN [SAML][LAX] saml.lax_mode is ENABLED: legacy SAML accounts not yet bound to a stable identity will be auto-bound to the subject of the current assertion at login (audited). This re-opens the low-privilege email-reassignment vector for the switched accounts. Prefer the explicit, audited migrate-saml-account transition; disable lax_mode (default) unless you need the automatic switch.")
			}
		} else {
			logs.WriteLogFile("INFO [SAML] SAML Authentication deactivated (local auth)")
		}

		// Checks whether the users table is empty and guides the operator. The
		// initial admin account is no longer created with a default password
		// (vulnerability C1): it must be generated via "init-bootstrap-admin".
		{
			var count int
			err := dbConn.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
			if err == nil && count == 0 {
				exeName := "DSC-Admin-Console.exe"
				if p, pathErr := utils.ExePath(); pathErr == nil {
					exeName = filepath.Base(p)
				}
				logs.WriteLogFile(fmt.Sprintf("WARN [INITDB] No user in the database: create the initial admin account via \"%s init-bootstrap-admin\" (random password). The server no longer creates a default admin account.", exeName))
			}
		}

		// Pre-compute the content hash of every file under web/ so the {{asset}}
		// template function can append a cache-busting version to asset URLs and
		// the static handler can serve them immutable. A failure to index the web
		// dir is not fatal: {{asset}} degrades to the plain path and pages still
		// render (non-versioned assets just keep re-validating).
		if exePath, pathErr := utils.ExePath(); pathErr == nil {
			if initErr := staticassets.Init(filepath.Join(filepath.Dir(exePath), "web")); initErr != nil {
				logs.WriteLogFile(fmt.Sprintf("WARN [WEB] static assets cache-busting disabled: %v", initErr))
			}
		}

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
					logs.WriteLogFile(fmt.Sprintf("[DSC][TLS] Client certificate received: Subject=%s, Thumbprint=%s", subject, sha1sumLower))
					// Thumbprint verification if client certificate validation is enabled
					// We do NOT perform this check for the DSC registration route (PUT /PSDSCPullServer.svc/{node})
					isRegister := r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/PSDSCPullServer.svc/") && len(strings.Split(r.URL.Path, "/")) == 3
					if global.AppConfig.DSCPullServer.ClientCertValidationEnabled() && !isRegister {
						// Checks the presence of the thumbprint in the database (thumbprints
						// are stored in lowercase, the comparison stays index-friendly).
						registered, err := db.IsCertificateThumbprintRegistered(dbConn, sha1sumLower)
						if err != nil {
							logs.WriteLogFile(fmt.Sprintf("[DSC][TLS] Error verifying thumbprint: %v", err))
							http.Error(w, "Internal error verifying certificate", http.StatusInternalServerError)
							return
						}
						if !registered {
							logs.WriteLogFile(fmt.Sprintf("[DSC][TLS] Certificate thumbprint not recognized: %s", sha1sumLower))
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
		routes.RegisterWebRoutes(webMux, dbConn, auth.JwtOrAPITokenAuthMiddleware(dbConn), samlMiddleware)

		// Add the logging middleware. The category routes each HTTP access line
		// to the dedicated file: the core DSC server (endpoints
		// /PSDSCPullServer.svc/...) to dsc-pull-server-dsc.log, the Web UI/API
		// to dsc-pull-server-ui.log.
		// Security headers (nosniff, X-Frame-Options, minimal CSP, HSTS when
		// the client-facing scheme is HTTPS). See internal/middleware.
		securityHeaders := middleware.SecurityHeaders(global.AppConfig.WebUI.TrustedProxies)

		dscHandler := securityHeaders(logs.LoggingMiddleware(monitor.StatusCodeMiddleware(dscCertLogMiddleware(dscMux)), logs.CategoryDSC))

		// Gzip is the outermost middleware so it wraps the writer that reaches the
		// network: the vendored CSS/JS and the API JSON are transferred compressed
		// instead of in full, which matters most on the first page load. The DSC
		// protocol handler is left uncompressed (binary module downloads and a
		// machine-to-machine client that need not advertise gzip).
		webHandler := middleware.Gzip()(securityHeaders(logs.LoggingMiddleware(monitor.StatusCodeMiddleware(webMux), logs.CategoryUI)))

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
		dscReadHeader, dscRead, dscWrite, dscIdle := httpServerTimeouts(global.AppConfig.DSCPullServer)
		dscServer := &http.Server{
			Addr:              fmt.Sprintf(":%d", global.AppConfig.DSCPullServer.Port),
			Handler:           dscHandler,
			ReadHeaderTimeout: dscReadHeader,
			ReadTimeout:       dscRead,
			WriteTimeout:      dscWrite,
			IdleTimeout:       dscIdle,
		}
		if global.AppConfig.DSCPullServer.EnableHTTPS {
			certFile, keyFile := resolveCertKeyPath(global.AppConfig.DSCPullServer.CertFile, global.AppConfig.DSCPullServer.KeyFile)
			// Bypass CA verification: accept any presented client certificate
			tlsConfig := &tls.Config{
				MinVersion: tls.VersionTLS12,
			}
			// Checks whether client certificate validation is enabled.
			if global.AppConfig.DSCPullServer.ClientCertValidationEnabled() {
				// Always require a client certificate: the thumbprint middleware
				// (node enrollment) only runs if a certificate is presented.
				// bypass_ca_validation only conditions the CA chain validation,
				// not the requirement of a certificate.
				if global.AppConfig.DSCPullServer.BypassCAValidation {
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
				logs.WriteLogFile(fmt.Sprintf("WARN [DSC Core Server] Client certificate validation is disabled."))
			}
			dscServer.TLSConfig = tlsConfig
			go func() {
				logs.WriteLogFile(fmt.Sprintf("INFO [DSC Core Server] DSC Server (HTTPS) on :%d ...", global.AppConfig.DSCPullServer.Port))
				if err := dscServer.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
					logs.WriteLogFile(fmt.Sprintf("ERROR [DSC Core Server] Error starting HTTPS server: %v", err))
					srvErr <- err
				}
			}()
		} else {
			logs.WriteLogFile(fmt.Sprintf("WARN [DSC Core Server] DSC Server is listening in HTTP (no TLS) on :%d ...", global.AppConfig.DSCPullServer.Port))
			go func() {
				if err := dscServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					logs.WriteLogFile(fmt.Sprintf("ERROR [DSC WebUi] Error starting HTTP server: %v", err))
					srvErr <- err
				}
			}()
		}

		// WebUI / API server
		webReadHeader, webRead, webWrite, webIdle := httpServerTimeouts(global.AppConfig.WebUI)
		webServer := &http.Server{
			Addr:              fmt.Sprintf(":%d", global.AppConfig.WebUI.Port),
			Handler:           webHandler,
			ReadHeaderTimeout: webReadHeader,
			ReadTimeout:       webRead,
			WriteTimeout:      webWrite,
			IdleTimeout:       webIdle,
		}
		if global.AppConfig.WebUI.EnableHTTPS {
			certFile, keyFile := resolveCertKeyPath(global.AppConfig.WebUI.CertFile, global.AppConfig.WebUI.KeyFile)
			go func() {
				logs.WriteLogFile(fmt.Sprintf("INFO [DSC WebUI] UI/API (HTTPS) on :%d ... (UI on /web/)", global.AppConfig.WebUI.Port))
				if err := webServer.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
					logs.WriteLogFile(fmt.Sprintf("ERROR [DSC WebUI] Error starting HTTPS server: %v", err))
					srvErr <- err
				}
			}()
		} else {
			logs.WriteLogFile(fmt.Sprintf("WARN [DSC WebUI] UI/API is listening in HTTP (no TLS) on :%d ... (UI on /web/)", global.AppConfig.WebUI.Port))
			logs.WriteLogFile("WARN [SECURITY] The Web UI / API is served over plain HTTP. Credentials and JWT tokens transit unencrypted. Use HTTPS (enable_https: true) in production.")
			go func() {
				if err := webServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					logs.WriteLogFile(fmt.Sprintf("ERROR [DSC WebUI] Error starting HTTP server: %v", err))
					srvErr <- err
				}
			}()
		}

		// Blocks until shutdown, then gracefully closes both servers.
		return shutdownServers(ctx, srvErr, dscServer, webServer)
	}

	if runtime.GOOS == "windows" {
		err := service.StartWindowsService(runApp)
		if err != nil {
			logs.WriteLogFile(fmt.Sprintf("ERROR [SERVICE] %v", err))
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
			logs.WriteLogFile(fmt.Sprintf("ERROR [APP] %v", err))
			os.Exit(1)
		}
	}
}
