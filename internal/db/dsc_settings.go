package db

import (
	"database/sql"
	"regexp"

	"go-dsc-pull/internal/logs"
)

// DscSettings regroupe les réglages du serveur DSC stockés en base (table
// dsc_settings, mono-ligne id=1). Contrairement à la configuration du fichier
// config.json, ces valeurs sont ajustables à chaud via l'API admin sans
// redémarrage du service.
//
//   - CertificateRotationEnabled: active l'émission de l'en-tête
//     DSC-certificateRotation (§2.2.2.8 du MS-DSCPM) vers les nœuds dont le
//     certificat est dans la fenêtre de renouvellement. Opt-in (défaut 0).
//   - CertificateRenewalDays: fenêtre de renouvellement, en jours avant
//     l'expiration du certificat. Par défaut 30 jours.
//   - ReregistrationMode: politique de ré-enregistrement des nœuds persistants
//     (#87). Valeurs : deny (défaut), approval, proof, window, allow.
//   - EphemeralReregistrationMode: politique de ré-enregistrement des nœuds
//     éphémères (agents.persistent=0). Mêmes valeurs, mais défaut allow :
//     contrairement aux nœuds persistants, un nœud éphémère se ré-enregistre
//     librement tant qu'aucun durcissement n'est configuré.
//   - DefaultPersistent: défaut appliqué aux NOUVEAUX nœuds (persistant ou non).
//   - PersistentNameRegex: règle optionnelle (regex RE2, appliquée sur
//     agents.node_name) qui MARQUE persistant tout nœud dont le nom matche.
//     La règle ne fait que durcir : elle ne démarque jamais un nœud.
type DscSettings struct {
	CertificateRotationEnabled  bool    `json:"certificate_rotation_enabled"`
	CertificateRenewalDays      int     `json:"certificate_renewal_days"`
	ReregistrationMode          string  `json:"reregistration_mode"`
	EphemeralReregistrationMode string  `json:"ephemeral_reregistration_mode"`
	DefaultPersistent           bool    `json:"default_persistent"`
	PersistentNameRegex         *string `json:"persistent_name_regex"`
	LegacyImported              bool    `json:"-"`
	UpdatedAt                   string  `json:"-"`
}

// GetDscSettings lit la rangée unique (id=1) de la table dsc_settings.
func GetDscSettings(database *sql.DB) (DscSettings, error) {
	var settings DscSettings
	err := database.QueryRow(`SELECT certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, legacy_imported FROM dsc_settings WHERE id = 1`).Scan(
		&settings.CertificateRotationEnabled,
		&settings.CertificateRenewalDays,
		&settings.ReregistrationMode,
		&settings.EphemeralReregistrationMode,
		&settings.DefaultPersistent,
		&settings.PersistentNameRegex,
		&settings.LegacyImported,
	)
	return settings, err
}

// SaveDscSettings écrit la rangée unique (id=1) de la table dsc_settings, en
// UPDATE si elle existe, sinon en INSERT. Le comportement diffère selon le
// pilote (SQLite : ON CONFLICT ; MSSQL : IF EXISTS/ELSE).
func SaveDscSettings(database *sql.DB, driver string, settings DscSettings) error {
	nowExpr := NowExpr(driver)
	if driver == "mssql" || driver == "sqlserver" {
		_, err := database.Exec(`IF EXISTS (SELECT 1 FROM dsc_settings WHERE id = 1)
UPDATE dsc_settings SET certificate_rotation_enabled = ?, certificate_renewal_days = ?, reregistration_mode = ?, ephemeral_reregistration_mode = ?, default_persistent = ?, persistent_name_regex = ?, legacy_imported = ?, updated_at = `+nowExpr+` WHERE id = 1
ELSE
INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, legacy_imported) VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
			settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.LegacyImported,
			settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.LegacyImported,
		)
		return err
	}
	_, err := database.Exec(`INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, reregistration_mode, ephemeral_reregistration_mode, default_persistent, persistent_name_regex, legacy_imported, updated_at)
VALUES (1, ?, ?, ?, ?, ?, ?, ?, `+nowExpr+`)
ON CONFLICT(id) DO UPDATE SET certificate_rotation_enabled = excluded.certificate_rotation_enabled, certificate_renewal_days = excluded.certificate_renewal_days, reregistration_mode = excluded.reregistration_mode, ephemeral_reregistration_mode = excluded.ephemeral_reregistration_mode, default_persistent = excluded.default_persistent, persistent_name_regex = excluded.persistent_name_regex, legacy_imported = excluded.legacy_imported, updated_at = `+nowExpr+``,
		settings.CertificateRotationEnabled, settings.CertificateRenewalDays, settings.ReregistrationMode, settings.EphemeralReregistrationMode, settings.DefaultPersistent, settings.PersistentNameRegex, settings.LegacyImported,
	)
	return err
}

// ApplyPersistentNameRule marque persistant (persistent = 1) tous les nœuds NON
// persistants dont le nom (agents.node_name) matche la regex RE2 fournie. La
// règle ne fait que durcir : elle ne démarque jamais un nœud. Si dryRun est
// vrai, elle ne fait que compter les nœuds qui correspondraient (aucune
// écriture). Retourne le nombre de nœuds matchés et le nombre modifiés.
//
// Le matching est fait en Go (pas en SQL) car ni SQLite ni MSSQL n'offrent un
// opérateur REGEXP portable ; la regex RE2 (package regexp) est en temps
// linéaire, donc insensible aux attaques par backtracking catastrophique.
func ApplyPersistentNameRule(database *sql.DB, re *regexp.Regexp, dryRun bool) (matched, applied int, err error) {
	rows, err := database.Query(`SELECT agent_id, node_name FROM agents WHERE persistent = 0 AND deleted_at IS NULL`)
	if err != nil {
		return 0, 0, err
	}
	var ids []string
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return 0, 0, err
		}
		if re.MatchString(name) {
			matched++
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if dryRun {
		return matched, 0, nil
	}
	for _, id := range ids {
		if _, err := database.Exec(`UPDATE agents SET persistent = 1 WHERE agent_id = ? AND persistent = 0`, id); err != nil {
			return matched, applied, err
		}
		applied++
	}
	return matched, applied, nil
}

// defaultReregistrationMode est le mode appliqué quand dsc_settings n'en porte
// pas (rangée existante antérieure à #87) ou qu'une valeur inconnue est stockée.
const defaultReregistrationMode = "deny"

// ephemeralReregistrationModeDefault est le mode par défaut pour les nœuds
// éphémères (non persistants). allow : contrairement à un nœud persistant, un
// nœud éphémère se ré-enregistre librement tant qu'aucun durcissement n'est
// configuré. L'opérateur peut durcir (deny/approval/proof/window).
const ephemeralReregistrationModeDefault = "allow"

// validReregistrationModeDB restreint les valeurs acceptées pour la politique de
// ré-enregistrement des nœuds persistants et éphémères (#87).
func validReregistrationModeDB(mode string) bool {
	switch mode {
	case "deny", "approval", "proof", "window", "allow":
		return true
	}
	return false
}

// InitializeDscSettings garantit que la rangée (id=1) existe et que les valeurs
// retenues sont saines (défauts applicables). Retourne les réglages courants.
func InitializeDscSettings(database *sql.DB, driver string) (DscSettings, error) {
	settings, err := GetDscSettings(database)
	if err != nil {
		return DscSettings{}, err
	}
	changed := false
	if settings.CertificateRenewalDays <= 0 {
		settings.CertificateRenewalDays = 30
		changed = true
	}
	if !validReregistrationModeDB(settings.ReregistrationMode) {
		// Rangée antérieure à #87 : on applique le défaut (deny), le plus sûr.
		settings.ReregistrationMode = defaultReregistrationMode
		changed = true
	}
	if !validReregistrationModeDB(settings.EphemeralReregistrationMode) {
		// Défaut pour les nœuds éphémères : allow (ré-enregistrement libre).
		settings.EphemeralReregistrationMode = ephemeralReregistrationModeDefault
		changed = true
	}
	if !settings.LegacyImported {
		settings.LegacyImported = true
		changed = true
	}
	if changed {
		if err := SaveDscSettings(database, driver, settings); err != nil {
			return DscSettings{}, err
		}
	}
	// Le mode "allow" autorise tout ré-enregistrement d'un nœud persistant :
	// c'est le mode le plus permissif, on le signale clairement au démarrage.
	if settings.ReregistrationMode == "allow" {
		_ = logs.WriteLogFile("WARNING [INITDB] dsc_settings.reregistration_mode=allow: re-registration of persistent nodes is permitted (no proof, no approval). This weakens the identity guarantee.")
	}
	return settings, nil
}
