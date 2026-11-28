package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"go-dsc-pull/internal/auth"
	"go-dsc-pull/internal/db"
	"go-dsc-pull/internal/global"
)

// DscSettingsDTO est le corps JSON échangé avec l'API admin /api/v1/dsc/settings.
type DscSettingsDTO struct {
	CertificateRotationEnabled  bool    `json:"certificate_rotation_enabled"`
	CertificateRenewalDays      int     `json:"certificate_renewal_days"`
	ReregistrationMode          string  `json:"reregistration_mode"`
	EphemeralReregistrationMode string  `json:"ephemeral_reregistration_mode"`
	DefaultPersistent           bool    `json:"default_persistent"`
	PersistentNameRegex         *string `json:"persistent_name_regex"`
}

// normalizePersistentRegex valide la règle de nom « persistant » (#2). Retourne
// la regex à stocker (nil si désactivée) ou une erreur si la regex fournie est
// invalide. Go regexp utilise RE2 (temps linéaire) : pas de ReDoS.
func normalizePersistentRegex(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, nil
	}
	if _, err := regexp.Compile(trimmed); err != nil {
		return nil, err
	}
	return &trimmed, nil
}

// DscSettingsAPIHandler expose en lecture/écriture les réglages DSC stockés en
// base (table dsc_settings) : activation du renouvellement de certificat,
// fenêtre (en jours) avant expiration et politique de ré-enregistrement des
// nœuds persistants (#87). GET renvoie les réglages courants ; PUT les met à
// jour. Admin uniquement (filtré au niveau des routes).
func DscSettingsAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	database := db.Shared()
	if database == nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	switch r.Method {
	case http.MethodGet:
		settings, err := db.GetDscSettings(database)
		if err != nil {
			http.Error(w, "Failed to load DSC settings", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(DscSettingsDTO{
			CertificateRotationEnabled:  settings.CertificateRotationEnabled,
			CertificateRenewalDays:      settings.CertificateRenewalDays,
			ReregistrationMode:          settings.ReregistrationMode,
			EphemeralReregistrationMode: settings.EphemeralReregistrationMode,
			DefaultPersistent:           settings.DefaultPersistent,
			PersistentNameRegex:         settings.PersistentNameRegex,
		})

	case http.MethodPut:
		var req DscSettingsDTO
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid JSON", http.StatusBadRequest)
			return
		}
		if req.CertificateRenewalDays <= 0 {
			http.Error(w, "certificate_renewal_days must be > 0", http.StatusBadRequest)
			return
		}
		// La politique de ré-enregistrement n'accepte que les modes reconnus.
		if !validReregistrationMode(req.ReregistrationMode) {
			http.Error(w, "reregistration_mode must be one of deny, approval, proof, window, allow", http.StatusBadRequest)
			return
		}
		if !validReregistrationMode(req.EphemeralReregistrationMode) {
			http.Error(w, "ephemeral_reregistration_mode must be one of deny, approval, proof, window, allow", http.StatusBadRequest)
			return
		}
		// La règle de nom « persistant » (#2) doit être une regex valide (RE2).
		regexVal, err := normalizePersistentRegex(req.PersistentNameRegex)
		if err != nil {
			http.Error(w, "persistent_name_regex: "+err.Error(), http.StatusBadRequest)
			return
		}
		driver := global.AppConfig.Database.Driver
		if err := db.SaveDscSettings(database, driver, db.DscSettings{
			CertificateRotationEnabled:  req.CertificateRotationEnabled,
			CertificateRenewalDays:      req.CertificateRenewalDays,
			ReregistrationMode:          req.ReregistrationMode,
			EphemeralReregistrationMode: req.EphemeralReregistrationMode,
			DefaultPersistent:           req.DefaultPersistent,
			PersistentNameRegex:         regexVal,
			LegacyImported:              true,
		}); err != nil {
			http.Error(w, "Failed to save DSC settings", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(req)

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// PersistentRuleApplyHandler applique (ou teste) la règle de nom « persistant »
// (#2) : marque persistant tous les nœuds NON persistants dont le nom matche la
// regex stockée dans dsc_settings.persistent_name_regex. La règle ne fait que
// durcir — elle ne démarque jamais un nœud.
//
// POST /api/v1/dsc/settings/persistent-rule/apply, corps JSON optionnel
// {"dry_run": true|false}. Avec dry_run=true, la règle est seulement évaluée
// (aucune écriture) ; sinon les nœuds correspondants sont marqués persistant.
// Admin uniquement (filtré au niveau des routes).
func PersistentRuleApplyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	database := db.Shared()
	if database == nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if !auth.IsAdmin(r, database) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	var req struct {
		DryRun bool    `json:"dry_run"`
		Regex  *string `json:"regex"`
	}
	// Le corps est optionnel : sur un body vide on retombe sur le comportement
	// par défaut (application réelle de la règle stockée).
	_ = json.NewDecoder(r.Body).Decode(&req)

	// La regex évaluée est soit celle fournie dans le corps (aperçu/application
	// depuis le formulaire), soit celle stockée en base.
	regexStr := ""
	if req.Regex != nil {
		regexStr = strings.TrimSpace(*req.Regex)
	}
	if regexStr == "" {
		settings, err := db.GetDscSettings(database)
		if err != nil {
			http.Error(w, "Failed to load DSC settings", http.StatusInternalServerError)
			return
		}
		if settings.PersistentNameRegex != nil {
			regexStr = strings.TrimSpace(*settings.PersistentNameRegex)
		}
	}
	if regexStr == "" {
		http.Error(w, "No persistent name rule configured", http.StatusBadRequest)
		return
	}
	re, err := regexp.Compile(regexStr)
	if err != nil {
		http.Error(w, "persistent_name_regex: "+err.Error(), http.StatusBadRequest)
		return
	}
	matched, applied, err := db.ApplyPersistentNameRule(database, re, req.DryRun)
	if err != nil {
		http.Error(w, "DB update error", http.StatusInternalServerError)
		return
	}
	if !req.DryRun && applied > 0 {
		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
		_ = db.InsertAudit(database, global.AppConfig.Database.Driver, actor, "agent.persistent_rule_apply", "agent",
			fmt.Sprintf("Applied persistent name rule %q: matched=%d applied=%d", regexStr, matched, applied), ip)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"matched": matched, "applied": applied, "dry_run": req.DryRun})
}
