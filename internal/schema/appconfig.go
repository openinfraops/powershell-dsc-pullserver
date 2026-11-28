package schema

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
	ReadHeaderTimeoutSeconds   int  `json:"read_header_timeout_seconds"`
	ReadTimeoutSeconds         int  `json:"read_timeout_seconds"`
	WriteTimeoutSeconds        int  `json:"write_timeout_seconds"`
	IdleTimeoutSeconds         int  `json:"idle_timeout_seconds"`
	EnableClientCertValidation bool `json:"enable_client_cert_validation"`
	BypassCAValidation         bool `json:"bypass_ca_validation"`
	// SecretCertificateFile est le chemin du certificat PUBLIC (.cer) utilisé
	// pour chiffrer les secrets de la configuration (Convert-PasswordForDSC).
	// Il est passé au script compilateur via l'argument -PublicKeyPath.
	SecretCertificateFile string `json:"secret_certificate_file"`
	// SecretCertificateThumbprint est l'empreinte SHA1 du certificat de
	// chiffrement (avec sa clé privée) installé dans le magasin LocalMachine
	// "My". Le script compilateur s'en sert pour déchiffrer les valeurs
	// [Encrypted] via Unprotect-CmsMessage. Optionnel : vide => pas de
	// déchiffrement de secrets.
	SecretCertificateThumbprint             string `json:"secret_certificate_thumbprint"`
	RegistrationKey                         string `json:"registrationKey"`
	SharedAccessSecret                      string `json:"shared_secret"`
	EnableReportAutoCleanup                 bool   `json:"enable_report_auto_cleanup"`
	ReportRetentionDays                     int    `json:"report_retention_days"`
	ReportCleanupIntervalMins               int    `json:"report_cleanup_interval_mins"`
	EnableReleaseCheck                      bool   `json:"enable_release_check"`
	ReleaseCheckIntervalMins                int    `json:"release_check_interval_mins"`
	EnableLogRotation                       bool   `json:"enable_log_rotation"`
	LogRotateMaxSizeMB                      int    `json:"log_rotate_max_size_mb"`
	LogRotateMaxBackups                     int    `json:"log_rotate_max_backups"`
	LogRotateMaxAgeDays                     int    `json:"log_rotate_max_age_days"`
	// DisableCategoryLogs désactive l'écriture des fichiers de log par catégorie
	// (dsc-pull-server-{ui,dsc,scheduler,core}.log) en plus du log combiné
	// dsc-pull-server.log. Absent/false (défaut) => fichiers par catégorie actifs.
	DisableCategoryLogs bool `json:"disable_category_logs"`
	LegacyConfigurationRepoEnabled          bool   `json:"enable_configuration_repo_sync"`
	LegacyConfigurationRepoURL              string `json:"configuration_repo_url"`
	LegacyConfigurationRepoBranch           string `json:"configuration_repo_branch"`
	LegacyConfigurationRepoDirectory        string `json:"configuration_repo_directory"`
	LegacyConfigurationCompilerScript       string `json:"configuration_compiler_script"`
	LegacyConfigurationPowerShellExecutable string `json:"configuration_powershell_executable"`
	LegacyConfigurationRepoUsername         string `json:"configuration_repo_username"`
	LegacyConfigurationRepoPassword         string `json:"configuration_repo_password"`
	LegacyConfigurationRepoSyncIntervalMins int    `json:"configuration_repo_sync_interval_mins"`
	// MetricsToken est un jeton optionnel qui protège le endpoint GET /metrics
	// (format texte Prometheus). S'il est défini, une requête doit présenter ce
	// jeton via un en-tête "Authorization: Bearer <token>" ou un paramètre
	// "?token=<token>". Le endpoint /metrics accepte aussi un token API
	// utilisateur valide (le même que /api/v1/*, "Authorization: Token
	// <token>"), même lorsque MetricsToken est vide. Le endpoint /health reste,
	// lui, non authentifié.
	MetricsToken string `json:"metrics_token"`
	// TrustedProxies liste les adresses IP ou CIDR des reverse-proxies de
	// confiance. Si le client direct appartient à cette liste, les en-têtes
	// X-Forwarded-For / X-Real-IP sont honorés pour déduire l'IP réelle d'un
	// client ; sinon ces en-têtes sont ignorés (anti-contournement du
	// rate-limit par spoofing).
	TrustedProxies                          []string `json:"trusted_proxies"`
	EnableAgentPurge                        bool     `json:"enable_agent_purge"`
	AgentPurgeRetentionDays                 int      `json:"agent_purge_retention_days"`
	AgentPurgeIntervalMins                  int      `json:"agent_purge_interval_mins"`
	EnableConfigurationVersionCleanup       bool     `json:"enable_configuration_version_cleanup"`
	ConfigurationVersionMaxKeep             int      `json:"configuration_version_max_keep"`
	ConfigurationVersionCleanupIntervalMins int      `json:"configuration_version_cleanup_interval_mins"`
	// EnableEphemeralNodeCleanup active la tâche planifiée qui met en corbeille
	// (soft-delete) les nœuds éphémères (agents.persistent=0) inactifs. Désactivée
	// par défaut : les nœuds éphémères sont laissés en place jusqu'à la purge
	// définitive de la tâche « agent purge ».
	EnableEphemeralNodeCleanup bool `json:"enable_ephemeral_node_cleanup"`
	// EphemeralNodeInactiveDays est la durée d'inactivité (en jours, basée sur
	// agents.last_communication) avant de mettre un nœud éphémère en corbeille.
	// 0/absent -> défaut 30.
	EphemeralNodeInactiveDays int `json:"ephemeral_node_inactive_days"`
	// EphemeralNodeCleanupIntervalMins est la fréquence (en minutes) de la tâche.
	// 0/absent -> défaut 1440 (1x/jour).
	EphemeralNodeCleanupIntervalMins int `json:"ephemeral_node_cleanup_interval_mins"`
	// RebootLoopThreshold est le nombre N de rapports consécutifs demandant un
	// redémarrage au-delà duquel un nœud est marqué en "boucle de redémarrage"
	// (reboot_loop). 0/absent -> défaut 3.
	RebootLoopThreshold int `json:"reboot_loop_threshold"`
	// RebootLoopWindowMins est la fenêtre minimale (en minutes) sur laquelle les
	// N rapports doivent se produire pour déclencher la détection de boucle.
	// 0/absent -> défaut 60.
	RebootLoopWindowMins int `json:"reboot_loop_window_mins"`
	// EnableErrorDetection active la tâche périodique de détection d'erreurs
	// (spike, nouvelle erreur, erreur après déploiement).
	EnableErrorDetection bool `json:"enable_error_detection"`
	// ErrorDetectionIntervalMins est la fréquence (en minutes) de la tâche de
	// détection. 0/absent -> défaut 5.
	ErrorDetectionIntervalMins int `json:"error_detection_interval_mins"`
	// ErrorSpikeMinNodes est le nombre N minimal de nœuds touchés sur la dernière
	// heure pour déclencher un « spike ». 0/absent -> défaut 5.
	ErrorSpikeMinNodes int `json:"error_spike_min_nodes"`
	// ErrorSpikePercent est le pourcentage X des nœuds actifs qui, s'il donne un
	// seuil supérieur à N, remplace N. 0/absent -> défaut 10.
	ErrorSpikePercent int `json:"error_spike_percent"`
	// ErrorNewWindowHours est la fenêtre (en heures) sous laquelle une première
	// apparition est considérée comme une « nouvelle erreur ». 0 -> défaut 24.
	ErrorNewWindowHours int `json:"error_new_window_hours"`
	// ErrorDeploymentWindowMins est la fenêtre (en minutes) après la publication
	// de la dernière configuration dans laquelle une erreur est considérée comme
	// « apparue après déploiement ». 0 -> défaut 60.
	ErrorDeploymentWindowMins int `json:"error_deployment_window_mins"`
	// ErrorFingerprintDailyLimit borne le nombre d'empreintes distinctes qu'un
	// nœud peut créer par jour. 0/absent -> défaut 1000.
	ErrorFingerprintDailyLimit int `json:"error_fingerprint_daily_limit"`
	// ErrorCategories est la liste ordonnée (premier match gagnant) des règles de
	// catégorisation. Absente -> règles par défaut embarquées.
	ErrorCategories []CategoryRule `json:"error_categories"`
	// ErrorDetectionRepeatMinutes est le délai minimal entre deux alertes pour une
	// même empreinte. 0 -> aucune déduplication temporelle.
	ErrorDetectionRepeatMinutes int `json:"error_detection_repeat_minutes"`
	// ErrorDetectionGraceMinutes est la période de grâce après le démarrage d'un
	// nœud pendant laquelle une nouvelle erreur n'est pas alertée. 0 -> défaut 5.
	ErrorDetectionGraceMinutes int `json:"error_detection_grace_minutes"`
	// EnableIndexMaintenance active la tâche planifiée d'optimisation des index
	// (et, si IndexMaintenanceVacuum est vrai, le compactage du fichier SQLite).
	// Opt-in : désactivé par défaut. 0/absent -> désactivé.
	EnableIndexMaintenance bool `json:"enable_index_maintenance"`
	// IndexMaintenanceIntervalMins est la fréquence (en minutes) de la tâche
	// d'optimisation des index. 0/absent -> défaut 1440 (1x/jour).
	IndexMaintenanceIntervalMins int `json:"index_maintenance_interval_mins"`
	// IndexMaintenanceVacuum demande, en plus de l'optimisation, un VACUUM SQLite
	// (récupération des pages libres / réduction de la taille du fichier). Cette
	// opération requiert un accès exclusif et peut bloquer le serveur pendant son
	// exécution : réservée aux fenêtres de faible activité. Ignorée pour MSSQL.
	IndexMaintenanceVacuum bool `json:"index_maintenance_vacuum"`
}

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

// SyslogConfig configure l'envoi optionnel des logs applicatifs et des
// événements d'audit vers un serveur syslog (RFC 5424), en plus du fichier
// local. Désactivé par défaut pour ne pas affecter les installations
// existantes. L'émission est non bloquante : un serveur syslog lent ou
// injoignable n'impacte jamais les requêtes ni le cycle de pull DSC.
type SyslogConfig struct {
	// Enabled active l'envoi vers syslog (défaut: false).
	Enabled bool `json:"enabled"`
	// Network est le transport: "udp", "tcp" ou "tcp+tls" (RFC 5425, recommandé).
	Network string `json:"network"`
	// Address est l'adresse hôte:port du serveur syslog (ex: "syslog.local:6514").
	Address string `json:"address"`
	// Facility est la facility syslog (ex: "local0", "local7", "auth", "daemon").
	// Vide -> local0.
	Facility string `json:"facility"`
	// AppName est le champ APP-NAME RFC 5424 (max 48 caractères). Vide ->
	// "dsc-pull-server".
	AppName string `json:"app_name"`
	// MinLevel est le niveau minimal transmis: debug|info|warning|error|critical.
	// Vide -> info.
	MinLevel string `json:"min_level"`
	// CAFile est un chemin vers un bundle PEM d'autorités pour valider le
	// serveur syslog en tcp+tls. Vide -> magasin d'autorités système.
	CAFile string `json:"ca_file"`
	// ClientCertFile / ClientKeyFile : paire de certificat client optionnelle
	// pour le mTLS en tcp+tls. Doivent être renseignés ensemble.
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	// InsecureSkipVerify désactive la vérification du certificat du serveur
	// syslog (tcp+tls). À n'utiliser qu'en dernier recours ; déclenche un WARN
	// au démarrage.
	InsecureSkipVerify bool `json:"insecure_skip_verify"`
}

type DBConfig struct {
	Driver   string `json:"driver"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Database string `json:"name"`
}

type SAMLConfig struct {
	Enabled        bool                 `json:"enabled"`
	EntityID       string               `json:"entity_id"`
	IdpMetadataURL string               `json:"idp_metadata_url"`
	SPKeyFile      string               `json:"sp_key_file"`
	SPCertFile     string               `json:"sp_cert_file"`
	UserMapping    SAMLAttributeMapping `json:"user_mapping"`
	GroupMapping   SAMLGroupMapping     `json:"group_mapping"`
}

type SAMLAttributeMapping struct {
	Email     string `json:"email"`
	Sn        string `json:"sn"`
	GivenName string `json:"givenname"`
}

type SAMLGroupMapping struct {
	Attribute  string `json:"attribute"`
	AdminValue string `json:"admin_value"`
	UserValue  string `json:"user_value"`
}

type SAMLUserMapping map[string]string
