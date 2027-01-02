package config

import (
	"fmt"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

type HTTPConfig struct {
	Port        int    `json:"port"`
	EnableHTTPS bool   `json:"enable_https"`
	CertFile    string `json:"cert_file"`
	KeyFile     string `json:"key_file"`
	// HTTP server timeouts, in seconds. 0/absent -> sensible defaults
	// (read_header: 10, read: 120, write: 180, idle: 120). These guard against
	// slowloris-style connections: ReadHeaderTimeout bounds reading the request
	// headers, ReadTimeout the whole request, WriteTimeout the response (kept
	// generous so large MOF/module downloads are not cut off), IdleTimeout the
	// keep-alive idle time.
	ReadHeaderTimeoutSeconds int `json:"read_header_timeout_seconds"`
	ReadTimeoutSeconds       int `json:"read_timeout_seconds"`
	WriteTimeoutSeconds      int `json:"write_timeout_seconds"`
	IdleTimeoutSeconds       int `json:"idle_timeout_seconds"`
	// EnableClientCertValidation is a *bool so the config loader can tell an
	// absent key (nil) from an explicit false. When absent, the effective value
	// is true (secure-by-default): a deployment that merely forgets the key must
	// not silently run with the node's certificate-to-node binding skipped. An
	// explicit false is an intentional opt-out (see ClientCertValidationEnabled).
	EnableClientCertValidation *bool `json:"enable_client_cert_validation"`
	BypassCAValidation         bool  `json:"bypass_ca_validation"`
	// SecretCertificateFile is the path of the PUBLIC (.cer) certificate used to
	// encrypt the configuration secrets (Convert-DSCPassword). It is passed to the
	// compiler script via the -PublicKeyPath argument.
	SecretCertificateFile string `json:"secret_certificate_file"`
	// SecretCertificateThumbprint is the SHA1 thumbprint of the encryption
	// certificate (with its private key) installed in the LocalMachine "My" store.
	// The compiler script uses it to decrypt the [Encrypted] values via
	// Unprotect-CmsMessage. Optional: empty => no secret decryption.
	SecretCertificateThumbprint string `json:"secret_certificate_thumbprint"`
	// CredentialEncryptionKey is a secret used to encrypt at rest the
	// configuration-repository Git credential (repository_password) so it is
	// never stored in plaintext in the database. It is held outside the
	// database (in config.json, gitignored and written 0600). Generate it with
	// scripts/Generate-CredentialEncryptionKey.ps1, or set any strong passphrase
	// (it is SHA-256 derived). When a repository credential is configured the
	// application refuses to start if this key is missing or invalid. Rotate it
	// with the --rotate-credential-key subcommand.
	CredentialEncryptionKey   string `json:"credential_encryption_key"`
	RegistrationKey           string `json:"registrationKey"`
	SharedAccessSecret        string `json:"shared_secret"`
	EnableReportAutoCleanup   bool   `json:"enable_report_auto_cleanup"`
	ReportRetentionDays       int    `json:"report_retention_days"`
	ReportCleanupIntervalMins int    `json:"report_cleanup_interval_mins"`
	EnableReleaseCheck        bool   `json:"enable_release_check"`
	ReleaseCheckIntervalMins  int    `json:"release_check_interval_mins"`
	EnableLogRotation         bool   `json:"enable_log_rotation"`
	LogRotateMaxSizeMB        int    `json:"log_rotate_max_size_mb"`
	LogRotateMaxBackups       int    `json:"log_rotate_max_backups"`
	LogRotateMaxAgeDays       int    `json:"log_rotate_max_age_days"`
	// DisableCategoryLogs disables writing the per-category log files
	// (dsc-pull-server-{ui,dsc,scheduler,core}.log) in addition to the combined
	// dsc-pull-server.log. Absent/false (default) => per-category files active.
	DisableCategoryLogs bool `json:"disable_category_logs"`
	// LogLevel is the minimum severity written to the log files (OPT4/F25):
	// "debug", "info" (default), "warn" or "error". Debug is the hot per-poll path
	// that the pre-2.0.0 code always wrote; operators raising to debug get those
	// verbose lines back without the default log noise.
	LogLevel string `json:"log_level"`
	// LogFormat is the encoding of the log output (OPT4/F25): "text" (default)
	// or "json". Text is the human-readable console/file format; JSON emits one
	// JSON object per line, suitable for a log collector or SIEM.
	LogFormat                               string `json:"log_format"`
	LegacyConfigurationRepoEnabled          bool   `json:"enable_configuration_repo_sync"`
	LegacyConfigurationRepoURL              string `json:"configuration_repo_url"`
	LegacyConfigurationRepoBranch           string `json:"configuration_repo_branch"`
	LegacyConfigurationRepoDirectory        string `json:"configuration_repo_directory"`
	LegacyConfigurationCompilerScript       string `json:"configuration_compiler_script"`
	LegacyConfigurationPowerShellExecutable string `json:"configuration_powershell_executable"`
	LegacyConfigurationRepoUsername         string `json:"configuration_repo_username"`
	LegacyConfigurationRepoPassword         string `json:"configuration_repo_password"`
	LegacyConfigurationRepoSyncIntervalMins int    `json:"configuration_repo_sync_interval_mins"`
	// MetricsToken is an optional token protecting the GET /metrics endpoint
	// (Prometheus text format). If set, a request must present the token via an
	// "Authorization: Bearer <token>" header or a "?token=<token>" parameter.
	// The /metrics endpoint also accepts a valid user API token (the same as
	// /api/v1/*, "Authorization: Token <token>"), even when MetricsToken is empty.
	// The /health endpoint stays unauthenticated.
	MetricsToken string `json:"metrics_token"`
	// TrustedProxies lists the IP addresses or CIDR ranges of trusted
	// reverse-proxies. If the direct client belongs to this list, the
	// X-Forwarded-For / X-Real-IP headers are honored to deduce a client's real
	// IP; otherwise these headers are ignored (anti-bypass of the rate limit via
	// spoofing).
	TrustedProxies []string `json:"trusted_proxies"`
	// SessionIdleMinutes is the lifetime of each issued console session token
	// (seconds are not used; it is granularity minutes). 0/absent -> the default
	// 60 minutes. Renewal (POST /api/v1/session/refresh, only on user activity)
	// issues a fresh token with a new idle window: an operator who keeps working
	// is not signed out every 60 minutes, but a forgotten tab is not kept alive
	// because renewal happens only on browser activity.
	SessionIdleMinutes int `json:"session_idle_minutes"`
	// SessionMaxHours is the absolute maximum a console session may last from
	// its start (auth_time). 0/absent -> the default 12 hours. Once exceeded the
	// refresh endpoint refuses (401) and the operator must sign in again. A role
	// change therefore takes effect at the latest at the next renewal, or after
	// `session_idle_minutes` without activity.
	SessionMaxHours int `json:"session_max_hours"`
	// UIPath optionally points to a directory that overrides the embedded web UI
	// assets (templates/ and web/). Files found there take precedence over the
	// compiled-in assets, for customization. Empty/absent => the embedded assets
	// are used.
	UIPath                                  string `json:"ui_dir"`
	EnableAgentPurge                        bool   `json:"enable_agent_purge"`
	AgentPurgeRetentionDays                 int    `json:"agent_purge_retention_days"`
	AgentPurgeIntervalMins                  int    `json:"agent_purge_interval_mins"`
	EnableConfigurationVersionCleanup       bool   `json:"enable_configuration_version_cleanup"`
	ConfigurationVersionMaxKeep             int    `json:"configuration_version_max_keep"`
	ConfigurationVersionCleanupIntervalMins int    `json:"configuration_version_cleanup_interval_mins"`
	// EnableEphemeralNodeCleanup enables the scheduled task that soft-deletes
	// inactive ephemeral nodes (agents.persistent=0). Disabled by default: the
	// ephemeral nodes are left in place until the definitive purge of the
	// "agent purge" task.
	EnableEphemeralNodeCleanup bool `json:"enable_ephemeral_node_cleanup"`
	// EphemeralNodeInactiveDays is the inactivity duration (in days, based on
	// agents.last_communication) before an ephemeral node is soft-deleted.
	// 0/absent -> default 30.
	EphemeralNodeInactiveDays int `json:"ephemeral_node_inactive_days"`
	// EphemeralNodeCleanupIntervalMins is the frequency (in minutes) of the task.
	// 0/absent -> default 1440 (1x/day).
	EphemeralNodeCleanupIntervalMins int `json:"ephemeral_node_cleanup_interval_mins"`
	// RebootLoopThreshold is the number N of consecutive reports requesting a
	// reboot beyond which a node is flagged as in a "reboot loop" (reboot_loop).
	// 0/absent -> default 3.
	RebootLoopThreshold int `json:"reboot_loop_threshold"`
	// RebootLoopWindowMins is the minimum window (in minutes) within which the N
	// reports must occur to trigger loop detection. 0/absent -> default 60.
	RebootLoopWindowMins int `json:"reboot_loop_window_mins"`
	// EnableErrorDetection enables the periodic error-detection task
	// (spike, new error, error after deployment).
	EnableErrorDetection bool `json:"enable_error_detection"`
	// ErrorDetectionIntervalMins is the frequency (in minutes) of the detection
	// task. 0/absent -> default 5.
	ErrorDetectionIntervalMins int `json:"error_detection_interval_mins"`
	// ErrorSpikeMinNodes is the minimum number N of nodes affected over the last
	// hour to trigger a "spike". 0/absent -> default 5.
	ErrorSpikeMinNodes int `json:"error_spike_min_nodes"`
	// ErrorSpikePercent is the percentage X of active nodes which, if it gives a
	// threshold above N, replaces N. 0/absent -> default 10.
	ErrorSpikePercent int `json:"error_spike_percent"`
	// ErrorNewWindowHours is the window (in hours) within which a first occurrence
	// is considered a "new error". 0 -> default 24.
	ErrorNewWindowHours int `json:"error_new_window_hours"`
	// ErrorDeploymentWindowMins is the window (in minutes) after the publication
	// of the last configuration within which an error is considered to have
	// "appeared after deployment". 0 -> default 60.
	ErrorDeploymentWindowMins int `json:"error_deployment_window_mins"`
	// ErrorFingerprintDailyLimit bounds the number of distinct fingerprints a node
	// can create per day. 0/absent -> default 1000.
	ErrorFingerprintDailyLimit int `json:"error_fingerprint_daily_limit"`
	// ErrorCategories is the ordered list (first match wins) of categorization
	// rules. Absent -> embedded default rules.
	ErrorCategories []schema.CategoryRule `json:"error_categories"`
	// ErrorDetectionRepeatMinutes is the minimum delay between two alerts for the
	// same fingerprint. 0 -> no temporal deduplication.
	ErrorDetectionRepeatMinutes int `json:"error_detection_repeat_minutes"`
	// ErrorDetectionGraceMinutes is the grace period after a node starts during
	// which a new error is not alerted. 0 -> default 5.
	ErrorDetectionGraceMinutes int `json:"error_detection_grace_minutes"`
	// ErrorArchiveResolvedAfterDays is the number of days after which a group
	// left in "resolved" (and never seen again) is automatically archived into
	// the "Archived Errors" view by the error-detection task. 0/absent disables
	// the auto-archive.
	ErrorArchiveResolvedAfterDays int `json:"error_archive_resolved_after_days"`
	// EnableDriftDetection enables drift detection: it flags resources whose
	// state changes (flips out of / into desired) on successive reports while the
	// node's configuration (MOF checksum) has not changed.
	EnableDriftDetection bool `json:"enable_drift_detection"`
	// DriftDetectionIntervalMins is the frequency (in minutes) of the drift
	// detection/alert task. 0/absent -> default 5.
	DriftDetectionIntervalMins int `json:"drift_detection_interval_mins"`
	// DriftTransitionThreshold is the number of state flips a resource must show
	// within the drift period for a recurring/flip drift to be flagged.
	// 0/absent -> default 2.
	DriftTransitionThreshold int `json:"drift_transition_threshold"`
	// DriftPeriodHours is the window (in hours) within which a resource's state
	// transitions are counted for drift detection. 0/absent -> default 24.
	DriftPeriodHours int `json:"drift_period_hours"`
	// DriftAlertRepeatMinutes is the minimum delay between two alerts for the
	// same drift event. 0 -> no temporal deduplication.
	DriftAlertRepeatMinutes int `json:"drift_alert_repeat_minutes"`
	// DriftMaxResourcesPerReport is the cap on the number of resources recorded
	// for drift detection from a single report. A report that carries more
	// resource entries than this limit is truncated, so one report cannot create
	// an unbounded number of drift rows. 0/absent -> default 1000. This is a
	// safety bound; normal configurations are well below it.
	DriftMaxResourcesPerReport int `json:"drift_max_resources_per_report"`
	// EnableDriftRetentionCleanup enables the periodic deletion of drift events
	// that have been resolved for longer than DriftRetentionDays.
	EnableDriftRetentionCleanup bool `json:"enable_drift_retention_cleanup"`
	// DriftRetentionDays is the age (in days) after which a resolved drift event
	// is deleted by the retention task. 0/absent disables the task.
	DriftRetentionDays int `json:"drift_retention_days"`
	// DriftRetentionIntervalMins is the frequency (in minutes) of the drift-event
	// retention task. 0/absent -> default 1440 (1x/day).
	DriftRetentionIntervalMins int `json:"drift_retention_interval_mins"`
	// RolloutMonitorIntervalMins is the frequency (in minutes) of the progressive
	// rollout monitor task. It recomputes each deployment ring's gate state,
	// drives promotion and raises a tray alert when a ring is blocked or frozen.
	// 0/absent -> default 1. The task only does work when the global
	// "deploy by group" master switch (dsc_settings.group_deployment_enabled) is on.
	RolloutMonitorIntervalMins int `json:"rollout_monitor_interval_mins"`
	// EnableIndexMaintenance enables the scheduled index-optimization task (and,
	// if IndexMaintenanceVacuum is true, the SQLite file compaction). Opt-in:
	// disabled by default. 0/absent -> disabled.
	EnableIndexMaintenance bool `json:"enable_index_maintenance"`
	// IndexMaintenanceIntervalMins is the frequency (in minutes) of the
	// index-optimization task. 0/absent -> default 1440 (1x/day).
	IndexMaintenanceIntervalMins int `json:"index_maintenance_interval_mins"`
	// IndexMaintenanceVacuum requests, in addition to the optimization, a SQLite
	// VACUUM (reclaiming free pages / reducing the file size). This operation
	// requires exclusive access and may block the server during its execution:
	// reserved for low-activity windows. Ignored for MSSQL.
	IndexMaintenanceVacuum bool `json:"index_maintenance_vacuum"`
}

// ClientCertValidationEnabled reports whether client-certificate validation is
// active for the DSC pull endpoints. When enable_client_cert_validation is
// absent in config.json the pointer is nil, and we treat the setting as true
// (secure-by-default) so an operator who forgets the key does not silently run
// without mTLS node identity (report forgery / node takeover). An explicit
// false in the file is an intentional opt-out and is honored as-is.
func (h HTTPConfig) ClientCertValidationEnabled() bool {
	if h.EnableClientCertValidation == nil {
		return true
	}
	return *h.EnableClientCertValidation
}

// validateSession checks the console session settings (0 or absent = default).
func (h HTTPConfig) validateSession() error {
	if m := h.SessionIdleMinutes; m != 0 && (m < 5 || m > 1440) {
		return fmt.Errorf("web_ui.session_idle_minutes must be between 5 and 1440, got %d", m)
	}
	if m := h.SessionMaxHours; m != 0 && (m < 1 || m > 168) {
		return fmt.Errorf("web_ui.session_max_hours must be between 1 and 168, got %d", m)
	}
	if h.SessionIdleMinutesValue() > h.SessionMaxHoursValue()*60 {
		return fmt.Errorf("web_ui.session_idle_minutes (%d) must not exceed web_ui.session_max_hours (%d h)", h.SessionIdleMinutesValue(), h.SessionMaxHoursValue())
	}
	return nil
}

// SessionIdleMinutesValue returns the effective console session idle lifetime in
// minutes (default 60 when the key is absent or <= 0).
func (h HTTPConfig) SessionIdleMinutesValue() int {
	if h.SessionIdleMinutes <= 0 {
		return 60
	}
	return h.SessionIdleMinutes
}

// SessionMaxHoursValue returns the effective absolute console session maximum in
// hours (default 12 when the key is absent or <= 0).
func (h HTTPConfig) SessionMaxHoursValue() int {
	if h.SessionMaxHours <= 0 {
		return 12
	}
	return h.SessionMaxHours
}

// Ptr returns a pointer to v. It is used to hold an optional bool (such as
// EnableClientCertValidation) so an absent config key can be distinguished from
// an explicit false.
func Ptr[T any](v T) *T { return &v }

type AppConfig struct {
	Driver        string       `json:"driver"`
	Server        string       `json:"server"`
	Port          int          `json:"port"`
	User          string       `json:"user"`
	Password      string       `json:"password"`
	Database      DBConfig     `json:"database"`
	DSCPullServer HTTPConfig   `json:"dsc_pullserver"`
	WebUI         HTTPConfig   `json:"web_ui"`
	SAML          SAMLConfig   `json:"saml"`
	Syslog        SyslogConfig `json:"syslog"`
}

// SyslogConfig configures the optional sending of the application logs and audit
// events to a syslog server (RFC 5424), in addition to the local file. Disabled
// by default so it does not affect existing installations. Emission is
// non-blocking: a slow or unreachable syslog server never impacts requests nor
// the DSC pull cycle.
type SyslogConfig struct {
	// Enabled enables sending to syslog (default: false).
	Enabled bool `json:"enabled"`
	// Network is the transport: "udp", "tcp" or "tcp+tls" (RFC 5425, recommended).
	Network string `json:"network"`
	// Address is the host:port address of the syslog server (e.g. "syslog.local:6514").
	Address string `json:"address"`
	// Facility is the syslog facility (e.g. "local0", "local7", "auth", "daemon").
	// Empty -> local0.
	Facility string `json:"facility"`
	// AppName is the RFC 5424 APP-NAME field (max 48 chars). Empty ->
	// "dsc-pull-server".
	AppName string `json:"app_name"`
	// MinLevel is the minimum level forwarded: debug|info|warning|error|critical.
	// Empty -> info.
	MinLevel string `json:"min_level"`
	// CAFile is a path to a PEM authority bundle to validate the syslog server in
	// tcp+tls. Empty -> system authority store.
	CAFile string `json:"ca_file"`
	// ClientCertFile / ClientKeyFile: optional client certificate pair for mTLS
	// in tcp+tls. Must be provided together.
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	// InsecureSkipVerify disables the verification of the syslog server
	// certificate (tcp+tls). Use only as a last resort; triggers a startup WARN.
	InsecureSkipVerify bool `json:"insecure_skip_verify"`
}

type DBConfig struct {
	Driver   string `json:"driver"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Database string `json:"name"`
	// UseEncryption controls whether the SQL Server connection is encrypted
	// (go-mssqldb `encrypt` parameter). It is a *bool so an absent key is
	// distinguishable from an explicit false: when absent, the effective value
	// is true (secure-by-default), so database traffic is encrypted and an
	// operator who forgets the key does not silently fall back to an
	// unencrypted connection. An explicit false is an intentional opt-out.
	UseEncryption *bool `json:"use_encryption"`
	// TrustServerCertificate controls whether the SQL Server certificate is
	// validated (go-mssqldb `trustservercertificate`, default false). When false
	// the server certificate is validated; set true only for a self-signed
	// certificate you cannot add to the trust store.
	TrustServerCertificate bool `json:"trust_server_certificate"`
}

// UseEncryptionEnabled reports whether the SQL Server connection must be
// encrypted. When use_encryption is absent the pointer is nil and the setting is
// treated as true (secure-by-default).
func (c DBConfig) UseEncryptionEnabled() bool {
	if c.UseEncryption == nil {
		return true
	}
	return *c.UseEncryption
}

type SAMLConfig struct {
	Enabled        bool   `json:"enabled"`
	EntityID       string `json:"entity_id"`
	IdpMetadataURL string `json:"idp_metadata_url"`
	// IdpMetadataMode tells how the server gets the metadata of the IdP: "hybrid",
	// "online" or "offline". When it is empty, see SAMLConfig.MetadataMode.
	IdpMetadataMode string `json:"idp_metadata_mode,omitempty"`
	// IdpMetadataFile is the metadata file of the offline mode.
	IdpMetadataFile string `json:"idp_metadata_file,omitempty"`
	// IdpMetadataMaxAgeDays limits the use of the local copy of the metadata when the IdP
	// cannot be reached, in the hybrid mode. 0, the default, sets no limit.
	IdpMetadataMaxAgeDays int                  `json:"idp_metadata_max_age_days,omitempty"`
	SPKeyFile             string               `json:"sp_key_file"`
	SPCertFile            string               `json:"sp_cert_file"`
	UserMapping           SAMLAttributeMapping `json:"user_mapping"`
	GroupMapping          SAMLGroupMapping     `json:"group_mapping"`
	// LaxMode, when true, permits the login handler to auto-bind an ELIGIBLE
	// legacy SAML account (one not yet bound to a stable identity) to the stable
	// subject seen on the current assertion, instead of failing closed. It only
	// ever switches accounts that are not yet hard-bound; an account already
	// bound to a stable identity is never switched (that would re-open the
	// mutable-email binding / account takeover). OFF by default (fail-closed).
	//
	// WARNING: enabling this re-opens the low-privilege email-reassignment vector
	// for the accounts it switches (a different principal that now owns the e-mail
	// would be bound to that account). Use it only while migrating legacy
	// accounts, and prefer the explicit, audited `migrate-saml-account` command
	// for a controlled transition. Every switch is audited.
	LaxMode bool `json:"lax_mode"`
}

type SAMLAttributeMapping struct {
	Email     string `json:"email"`
	Sn        string `json:"sn"`
	GivenName string `json:"givenname"`
	// Subject, when set, names the SAML attribute whose value is used as the
	// immutable federated identity (in place of the assertion Subject/NameID).
	// It is required when the IdP issues a transient/entity NameID (an opaque
	// value re-issued on every login), e.g. Azure AD, where a stable attribute
	// such as objectidentifier must be used instead.
	Subject string `json:"subject,omitempty"`
}

type SAMLGroupMapping struct {
	Attribute  string `json:"attribute"`
	AdminValue string `json:"admin_value"`
	UserValue  string `json:"user_value"`
}
