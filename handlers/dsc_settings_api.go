package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
)

// DscSettingsDTO is the JSON body exchanged with the admin API /api/v1/dsc/settings.
type DscSettingsDTO struct {
	CertificateRotationEnabled  bool    `json:"certificate_rotation_enabled"`
	CertificateRenewalDays      int     `json:"certificate_renewal_days"`
	ReregistrationMode          string  `json:"reregistration_mode"`
	EphemeralReregistrationMode string  `json:"ephemeral_reregistration_mode"`
	DefaultPersistent           bool    `json:"default_persistent"`
	PersistentNameRegex         *string `json:"persistent_name_regex"`
	NonPersistentNameRegex      *string `json:"non_persistent_name_regex"`
	DriftEnabled                *bool   `json:"drift_enabled"`
	DriftDetectionIntervalMins  *int    `json:"drift_detection_interval_mins"`
	DriftTransitionThreshold    *int    `json:"drift_transition_threshold"`
	DriftPeriodHours            *int    `json:"drift_period_hours"`
	DriftAlertRepeatMinutes     *int    `json:"drift_alert_repeat_minutes"`
	DriftMaxResourcesPerReport  *int    `json:"drift_max_resources_per_report"`
	RegistrationValidationMode  string  `json:"registration_validation_mode"`
	GroupDeploymentEnabled      bool    `json:"group_deployment_enabled"`
	// GroupDeploymentPaused is the global deploy-by-group pause (Partie B.2): when
	// true the rollout is suspended for every ring (a clean stop) without opening
	// the gate.
	GroupDeploymentPaused bool `json:"group_deployment_paused"`
	// RolloutMembershipRefreshBatch is the per-tick membership cache batch the
	// rollout monitor re-resolves (Partie B.2 config, stored in the database).
	RolloutMembershipRefreshBatch int `json:"rollout_membership_refresh_batch"`
}

// normalizePersistentRegex validates the "persistent" name rule (#2). Returns the
// regex to store (nil if disabled) or an error if the provided regex is invalid.
// Go regexp uses RE2 (linear time): no ReDoS.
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

// normalizeNonPersistentRegex validates the "non-persistent" name rule (#2).
// Same semantics as normalizePersistentRegex: an empty/blank value disables the
// rule (nil); an invalid RE2 regex returns an error.
func normalizeNonPersistentRegex(raw *string) (*string, error) {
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

// DscSettingsAPIHandler exposes the DSC settings stored in the database
// (dsc_settings table) for read/write: certificate renewal activation, window
// (in days) before expiration, and the re-registration policy for persistent
// nodes (#87). GET returns the current settings; PUT updates them. Admin only
// (filtered at the routing level).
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
			NonPersistentNameRegex:      settings.NonPersistentNameRegex,
			DriftEnabled:                settings.DriftEnabled,
			DriftDetectionIntervalMins:  settings.DriftDetectionIntervalMins,
			DriftTransitionThreshold:    settings.DriftTransitionThreshold,
			DriftPeriodHours:            settings.DriftPeriodHours,
			DriftAlertRepeatMinutes:     settings.DriftAlertRepeatMinutes,
			DriftMaxResourcesPerReport:  settings.DriftMaxResourcesPerReport,
			RegistrationValidationMode:  settings.RegistrationValidationMode,
			GroupDeploymentEnabled:      settings.GroupDeploymentEnabled,
			GroupDeploymentPaused:       db.GroupDeploymentPaused(database),
			RolloutMembershipRefreshBatch: db.RolloutMembershipRefreshBatch(database),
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
		// The re-registration policy only accepts known modes.
		if !validReregistrationMode(req.ReregistrationMode) {
			http.Error(w, "reregistration_mode must be one of deny, approval, proof, window, allow", http.StatusBadRequest)
			return
		}
		if !validReregistrationMode(req.EphemeralReregistrationMode) {
			http.Error(w, "ephemeral_reregistration_mode must be one of deny, approval, proof, window, allow", http.StatusBadRequest)
			return
		}
		// The registration validation mode only accepts lax or strict.
		if !validRegistrationValidationMode(req.RegistrationValidationMode) {
			http.Error(w, "registration_validation_mode must be one of lax, strict", http.StatusBadRequest)
			return
		}
		// The "persistent" name rule (#2) must be a valid regex (RE2).
		regexVal, err := normalizePersistentRegex(req.PersistentNameRegex)
		if err != nil {
			http.Error(w, "persistent_name_regex: "+err.Error(), http.StatusBadRequest)
			return
		}
		// The "non-persistent" name rule (#2) must be a valid regex (RE2).
		nonPersistRegexVal, err := normalizeNonPersistentRegex(req.NonPersistentNameRegex)
		if err != nil {
			http.Error(w, "non_persistent_name_regex: "+err.Error(), http.StatusBadRequest)
			return
		}
		// Drift-detection knobs, when provided, must be positive (or, for the
		// transition threshold, non-negative).
		if req.DriftDetectionIntervalMins != nil && *req.DriftDetectionIntervalMins <= 0 {
			http.Error(w, "drift_detection_interval_mins must be > 0", http.StatusBadRequest)
			return
		}
		if req.DriftTransitionThreshold != nil && *req.DriftTransitionThreshold < 0 {
			http.Error(w, "drift_transition_threshold must be >= 0", http.StatusBadRequest)
			return
		}
		if req.DriftPeriodHours != nil && *req.DriftPeriodHours <= 0 {
			http.Error(w, "drift_period_hours must be > 0", http.StatusBadRequest)
			return
		}
		if req.DriftAlertRepeatMinutes != nil && *req.DriftAlertRepeatMinutes <= 0 {
			http.Error(w, "drift_alert_repeat_minutes must be > 0", http.StatusBadRequest)
			return
		}
		if req.DriftMaxResourcesPerReport != nil && *req.DriftMaxResourcesPerReport <= 0 {
			http.Error(w, "drift_max_resources_per_report must be > 0", http.StatusBadRequest)
			return
		}
		if req.RolloutMembershipRefreshBatch < 0 {
			http.Error(w, "rollout_membership_refresh_batch must be >= 0", http.StatusBadRequest)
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
			NonPersistentNameRegex:      nonPersistRegexVal,
			DriftEnabled:                req.DriftEnabled,
			DriftDetectionIntervalMins:  req.DriftDetectionIntervalMins,
			DriftTransitionThreshold:    req.DriftTransitionThreshold,
			DriftPeriodHours:            req.DriftPeriodHours,
			DriftAlertRepeatMinutes:     req.DriftAlertRepeatMinutes,
			DriftMaxResourcesPerReport:  req.DriftMaxResourcesPerReport,
			RegistrationValidationMode:  req.RegistrationValidationMode,
			GroupDeploymentEnabled:      req.GroupDeploymentEnabled,
			LegacyImported:              true,
		}); err != nil {
			http.Error(w, "Failed to save DSC settings", http.StatusInternalServerError)
			return
		}
		// Partie B.2: persist the global pause and the membership refresh batch
		// directly (they are NOT part of the DscSettings struct/column list, so
		// they are updated via their own dedicated setters).
		if err := db.SetGroupDeploymentPaused(database, driver, req.GroupDeploymentPaused); err != nil {
			http.Error(w, "Failed to save rollout pause", http.StatusInternalServerError)
			return
		}
		if err := db.SetRolloutMembershipRefreshBatch(database, driver, req.RolloutMembershipRefreshBatch); err != nil {
			http.Error(w, "Failed to save membership refresh batch", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(req)

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// PersistentRuleApplyHandler applies (or tests) the "persistent" name rule (#2):
// marks as persistent all NON-persistent nodes whose name matches the regex
// stored in dsc_settings.persistent_name_regex. The rule only hardens — it never
// un-marks a node.
//
// POST /api/v1/dsc/settings/persistent-rule/apply, optional JSON body
// {"dry_run": true|false}. With dry_run=true, the rule is only evaluated
// (no write); otherwise the matching nodes are marked persistent. Admin only
// (filtered at the routing level).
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
	// The body is optional: on an empty body we fall back to the default
	// behavior (actually applying the stored rule).
	_ = json.NewDecoder(r.Body).Decode(&req)

	// The evaluated regex is either the one provided in the body (preview/apply
	// from the form) or the one stored in the database.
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

// NonPersistentRuleApplyHandler applies (or tests) the "non-persistent" name rule
// (#2): marks as NON-persistent all persistent nodes whose name matches the regex
// stored in dsc_settings.non_persistent_name_regex. The rule only loosens — it
// never marks a node as persistent.
//
// POST /api/v1/dsc/settings/non-persistent-rule/apply, optional JSON body
// {"dry_run": true|false}. With dry_run=true, the rule is only evaluated
// (no write); otherwise the matching nodes are marked non-persistent. Admin only
// (filtered at the routing level).
func NonPersistentRuleApplyHandler(w http.ResponseWriter, r *http.Request) {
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
	// The body is optional: on an empty body we fall back to the default
	// behavior (actually applying the stored rule).
	_ = json.NewDecoder(r.Body).Decode(&req)

	// The evaluated regex is either the one provided in the body (preview/apply
	// from the form) or the one stored in the database.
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
		if settings.NonPersistentNameRegex != nil {
			regexStr = strings.TrimSpace(*settings.NonPersistentNameRegex)
		}
	}
	if regexStr == "" {
		http.Error(w, "No non-persistent name rule configured", http.StatusBadRequest)
		return
	}
	re, err := regexp.Compile(regexStr)
	if err != nil {
		http.Error(w, "non_persistent_name_regex: "+err.Error(), http.StatusBadRequest)
		return
	}
	matched, applied, err := db.ApplyNonPersistentNameRule(database, re, req.DryRun)
	if err != nil {
		http.Error(w, "DB update error", http.StatusInternalServerError)
		return
	}
	if !req.DryRun && applied > 0 {
		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
		_ = db.InsertAudit(database, global.AppConfig.Database.Driver, actor, "agent.non_persistent_rule_apply", "agent",
			fmt.Sprintf("Applied non-persistent name rule %q: matched=%d applied=%d", regexStr, matched, applied), ip)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"matched": matched, "applied": applied, "dry_run": req.DryRun})
}
