package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// DscSettingsDTO is the JSON body exchanged with the admin API /api/v1/dsc/settings.
//
// The pointer fields from quarantine_enabled on (quarantine, mutable SAML NameID,
// global pause, refresh batch, console only, trashed nodes) keep their current value when a PUT omits
// them: a client that does not know a field must never reset it.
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
	// QuarantineEnabled is the switch for node quarantine (F2): a tagless node is
	// quarantined (never served) when on, and served as an Orphan when off.
	QuarantineEnabled *bool `json:"quarantine_enabled"`
	// QuarantineConfirmCount is the confirmation field required to turn the
	// quarantine switch on when doing so would quarantine nodes: it must equal the
	// number of active nodes that would be quarantined, or the API answers 409.
	QuarantineConfirmCount int `json:"quarantine_confirm_count"`
	// SamlAllowMutableNameID is the SEC4/F15 escape hatch: when true, a SAML
	// NameID whose format is mutable (emailAddress, unspecified or empty) is still
	// accepted to bind a federated identity. Fresh default false (refuse).
	SamlAllowMutableNameID *bool `json:"saml_allow_mutable_nameid"`
	// SamlAllowMutableConfirmCount is the confirmation field required to turn the
	// escape hatch OFF while SAML accounts are bound with a mutable format: it
	// must equal the number of such accounts, or the API answers 409.
	SamlAllowMutableConfirmCount int `json:"saml_allow_mutable_confirm_count"`
	// GroupDeploymentPaused is the global deploy-by-group pause (Partie B.2): when
	// true the rollout is suspended for every ring (a clean stop) without opening
	// the gate. A PUT can start it, never end it.
	GroupDeploymentPaused *bool `json:"group_deployment_paused"`
	// RolloutMembershipRefreshBatch is the per-tick membership cache batch the
	// rollout monitor re-resolves (Partie B.2 config, stored in the database). It
	// has no effect since 2.0.2.
	RolloutMembershipRefreshBatch *int `json:"rollout_membership_refresh_batch"`
	// RolloutConsoleOnly refuses to release a ring with an API token (#103).
	RolloutConsoleOnly *bool `json:"rollout_console_only"`
	// ReenrollTrashedNodes lets a node in the trash that is pre-enrolled again register
	// again (#138). It is refused when off.
	ReenrollTrashedNodes *bool `json:"reenroll_trashed_nodes"`
}

// normalizePersistentRegex validates the "persistent" name rule. Returns the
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

// normalizeNonPersistentRegex validates the "non-persistent" name rule.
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

// dscSettingsFlow carries the request context for the DSC settings read/write
// handler so the GET and PUT bodies can be decomposed into focused steps (F23:
// pure extraction, no logic change).
type dscSettingsFlow struct {
	w  http.ResponseWriter
	r  *http.Request
	db *sql.DB
}

// handleGet writes the current DSC settings.
func (f *dscSettingsFlow) handleGet() {
	settings, err := store.GetDscSettings(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load DSC settings", http.StatusInternalServerError)
		return
	}
	consoleOnly, err := store.RolloutConsoleOnly(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load DSC settings", http.StatusInternalServerError)
		return
	}
	reenroll, err := store.ReenrollTrashedNodes(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load DSC settings", http.StatusInternalServerError)
		return
	}
	paused, err := store.RolloutPauseSwitch(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load DSC settings", http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(f.w).Encode(DscSettingsDTO{
		CertificateRotationEnabled:    settings.CertificateRotationEnabled,
		CertificateRenewalDays:        settings.CertificateRenewalDays,
		ReregistrationMode:            settings.ReregistrationMode,
		EphemeralReregistrationMode:   settings.EphemeralReregistrationMode,
		DefaultPersistent:             settings.DefaultPersistent,
		PersistentNameRegex:           settings.PersistentNameRegex,
		NonPersistentNameRegex:        settings.NonPersistentNameRegex,
		DriftEnabled:                  settings.DriftEnabled,
		DriftDetectionIntervalMins:    settings.DriftDetectionIntervalMins,
		DriftTransitionThreshold:      settings.DriftTransitionThreshold,
		DriftPeriodHours:              settings.DriftPeriodHours,
		DriftAlertRepeatMinutes:       settings.DriftAlertRepeatMinutes,
		DriftMaxResourcesPerReport:    settings.DriftMaxResourcesPerReport,
		RegistrationValidationMode:    settings.RegistrationValidationMode,
		GroupDeploymentEnabled:        settings.GroupDeploymentEnabled,
		QuarantineEnabled:             &settings.QuarantineEnabled,
		SamlAllowMutableNameID:        &settings.SamlAllowMutableNameID,
		GroupDeploymentPaused:         &paused,
		RolloutMembershipRefreshBatch: config.Ptr(store.RolloutMembershipRefreshBatch(f.db)),
		RolloutConsoleOnly:            &consoleOnly,
		ReenrollTrashedNodes:          &reenroll,
	})
}

// handlePut decodes, validates and applies the settings update.
func (f *dscSettingsFlow) handlePut() {
	req, ok := f.decodePut()
	if !ok {
		return
	}
	regexVal, nonPersistRegexVal, ok := f.validatePut(&req)
	if !ok {
		return
	}
	// A PUT writes back what it read: another change in between would be lost, and a pause
	// or a switch turned on by an administrator with it.
	rolloutSwitchesMu.Lock()
	defer rolloutSwitchesMu.Unlock()
	current, err := store.GetDscSettings(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load current DSC settings", http.StatusInternalServerError)
		return
	}
	wasPaused, err := store.RolloutPauseSwitch(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load current DSC settings", http.StatusInternalServerError)
		return
	}
	wasConsoleOnly, err := store.RolloutConsoleOnly(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load current DSC settings", http.StatusInternalServerError)
		return
	}
	wasReenroll, err := store.ReenrollTrashedNodes(f.db)
	if err != nil {
		http.Error(f.w, "Failed to load current DSC settings", http.StatusInternalServerError)
		return
	}
	if req.ReenrollTrashedNodes == nil {
		req.ReenrollTrashedNodes = &wasReenroll
	}
	if req.GroupDeploymentPaused == nil || wasPaused {
		// A script that sends back what it read must not end a pause that started in the
		// meantime (#140). Only PUT /api/v1/rollout/pause ends it.
		req.GroupDeploymentPaused = &wasPaused
	}
	f.keepOmitted(&req, current)
	if req.RolloutConsoleOnly == nil {
		req.RolloutConsoleOnly = &wasConsoleOnly
	}
	// These changes can release a ring, or let a token do it afterwards.
	releases := (current.GroupDeploymentEnabled && !req.GroupDeploymentEnabled) ||
		(wasConsoleOnly && !*req.RolloutConsoleOnly) ||
		(current.QuarantineEnabled && !*req.QuarantineEnabled) ||
		(!current.SamlAllowMutableNameID && *req.SamlAllowMutableNameID)
	if releases && refuseOutsideConsole(f.w, f.r, f.db) {
		return
	}
	enabling, ok := f.applyConfirmChecks(&req, current)
	if !ok {
		return
	}
	if !f.saveSwitch("rollout_console_only", wasConsoleOnly, *req.RolloutConsoleOnly, store.SetRolloutConsoleOnly) ||
		!f.saveSwitch("reenroll_trashed_nodes", wasReenroll, *req.ReenrollTrashedNodes, store.SetReenrollTrashedNodes) {
		return
	}
	f.savePut(&req, current, wasPaused, regexVal, nonPersistRegexVal, enabling)
}

// saveSwitch writes and audits a setting that is on or off when it changes. It
// writes a response and returns false on an error.
func (f *dscSettingsFlow) saveSwitch(name string, was, on bool, set func(*sql.DB, bool) error) bool {
	if was == on {
		return true
	}
	if err := set(f.db, on); err != nil {
		http.Error(f.w, "Failed to save DSC settings", http.StatusInternalServerError)
		return false
	}
	_ = store.InsertAudit(f.db, config.Current.Database.Driver, currentUserEmail(f.r, f.db), "settings.update", "dsc_settings",
		fmt.Sprintf("%s set to %v", name, on), auth.ClientIP(f.r, config.Current.WebUI.TrustedProxies))
	return true
}

// keepOmitted fills the fields absent from the request with their current value.
func (f *dscSettingsFlow) keepOmitted(req *DscSettingsDTO, current store.DscSettings) {
	if req.QuarantineEnabled == nil {
		req.QuarantineEnabled = &current.QuarantineEnabled
	}
	if req.SamlAllowMutableNameID == nil {
		req.SamlAllowMutableNameID = &current.SamlAllowMutableNameID
	}
	if req.RolloutMembershipRefreshBatch == nil {
		req.RolloutMembershipRefreshBatch = config.Ptr(store.RolloutMembershipRefreshBatch(f.db))
	}
}

// decodePut decodes the JSON body. It writes a response and returns false on a
// malformed body.
func (f *dscSettingsFlow) decodePut() (DscSettingsDTO, bool) {
	var req DscSettingsDTO
	if err := json.NewDecoder(f.r.Body).Decode(&req); err != nil {
		http.Error(f.w, "Invalid JSON", http.StatusBadRequest)
		return req, false
	}
	return req, true
}

// validatePut validates every supplied knob and normalizes the persistent /
// non-persistent name rules. It writes a response and returns false on the first
// invalid value.
func (f *dscSettingsFlow) validatePut(req *DscSettingsDTO) (regexVal, nonPersistRegexVal *string, ok bool) {
	if req.CertificateRenewalDays <= 0 {
		http.Error(f.w, "certificate_renewal_days must be > 0", http.StatusBadRequest)
		return nil, nil, false
	}
	// The re-registration policy only accepts known modes.
	if !dsc.ValidReregistrationMode(req.ReregistrationMode) {
		http.Error(f.w, "reregistration_mode must be one of deny, approval, proof, window, allow", http.StatusBadRequest)
		return nil, nil, false
	}
	if !dsc.ValidReregistrationMode(req.EphemeralReregistrationMode) {
		http.Error(f.w, "ephemeral_reregistration_mode must be one of deny, approval, proof, window, allow", http.StatusBadRequest)
		return nil, nil, false
	}
	// The registration validation mode only accepts lax or strict.
	if !dsc.ValidRegistrationValidationMode(req.RegistrationValidationMode) {
		http.Error(f.w, "registration_validation_mode must be one of lax, strict", http.StatusBadRequest)
		return nil, nil, false
	}
	// The "persistent" name rule must be a valid regex (RE2).
	var err error
	regexVal, err = normalizePersistentRegex(req.PersistentNameRegex)
	if err != nil {
		http.Error(f.w, "persistent_name_regex: "+err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	// The "non-persistent" name rule must be a valid regex (RE2).
	nonPersistRegexVal, err = normalizeNonPersistentRegex(req.NonPersistentNameRegex)
	if err != nil {
		http.Error(f.w, "non_persistent_name_regex: "+err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	// Drift-detection knobs, when provided, must be positive (or, for the
	// transition threshold, non-negative).
	if req.DriftDetectionIntervalMins != nil && *req.DriftDetectionIntervalMins <= 0 {
		http.Error(f.w, "drift_detection_interval_mins must be > 0", http.StatusBadRequest)
		return nil, nil, false
	}
	if req.DriftTransitionThreshold != nil && *req.DriftTransitionThreshold < 0 {
		http.Error(f.w, "drift_transition_threshold must be >= 0", http.StatusBadRequest)
		return nil, nil, false
	}
	if req.DriftPeriodHours != nil && *req.DriftPeriodHours <= 0 {
		http.Error(f.w, "drift_period_hours must be > 0", http.StatusBadRequest)
		return nil, nil, false
	}
	if req.DriftAlertRepeatMinutes != nil && *req.DriftAlertRepeatMinutes <= 0 {
		http.Error(f.w, "drift_alert_repeat_minutes must be > 0", http.StatusBadRequest)
		return nil, nil, false
	}
	if req.DriftMaxResourcesPerReport != nil && *req.DriftMaxResourcesPerReport <= 0 {
		http.Error(f.w, "drift_max_resources_per_report must be > 0", http.StatusBadRequest)
		return nil, nil, false
	}
	if req.RolloutMembershipRefreshBatch != nil && *req.RolloutMembershipRefreshBatch < 0 {
		http.Error(f.w, "rollout_membership_refresh_batch must be >= 0", http.StatusBadRequest)
		return nil, nil, false
	}
	return regexVal, nonPersistRegexVal, true
}

// applyConfirmChecks enforces the destructive-action confirmations (F2
// quarantine switch, SEC4/F15 mutable-NameID escape hatch). It returns whether
// the quarantine switch was just being enabled, and false if a confirmation is
// required.
func (f *dscSettingsFlow) applyConfirmChecks(req *DscSettingsDTO, current store.DscSettings) (enabling bool, ok bool) {
	// F2 â€” turning the quarantine switch on is destructive to tagless nodes:
	// they stop being served immediately. Ask for an explicit confirmation that
	// matches the number of nodes that would be quarantined.
	enabling = *req.QuarantineEnabled && !current.QuarantineEnabled
	if enabling {
		wouldQuarantine, qErr := store.CountWouldQuarantineAgents(f.db)
		if qErr != nil {
			http.Error(f.w, "Failed to compute quarantine impact", http.StatusInternalServerError)
			return false, false
		}
		if wouldQuarantine > 0 && req.QuarantineConfirmCount != wouldQuarantine {
			f.w.Header().Set("Content-Type", "application/json")
			f.w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(f.w).Encode(map[string]any{
				"error":                    "quarantine_enabled would quarantine " + fmt.Sprintf("%d", wouldQuarantine) + " node(s); set quarantine_confirm_count to confirm",
				"would_quarantine":         wouldQuarantine,
				"quarantine_confirm_count": wouldQuarantine,
			})
			return false, false
		}
	}
	// SEC4/F15 â€” turning the mutable-NameID escape hatch OFF does not unbind
	// any account, but it refuses later logins whose NameID format is mutable.
	// Ask for an explicit confirmation that matches the number of SAML accounts
	// currently bound with a mutable format, so the operator sees the impact.
	disablingMutable := !*req.SamlAllowMutableNameID && current.SamlAllowMutableNameID
	if disablingMutable {
		affected, mErr := store.CountMutableSAMLNameIDUsers(f.db)
		if mErr != nil {
			http.Error(f.w, "Failed to compute mutable NameID impact", http.StatusInternalServerError)
			return false, false
		}
		if affected > 0 && req.SamlAllowMutableConfirmCount != affected {
			f.w.Header().Set("Content-Type", "application/json")
			f.w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(f.w).Encode(map[string]any{
				"error":                            "saml_allow_mutable_nameid=0 would refuse " + fmt.Sprintf("%d", affected) + " SAML account(s) bound with a mutable NameID; set saml_allow_mutable_confirm_count to confirm",
				"saml_allow_mutable_affected":      affected,
				"saml_allow_mutable_confirm_count": affected,
			})
			return false, false
		}
	}
	return enabling, true
}

// savePut persists the settings, recomputes membership when the quarantine
// switch was just enabled, writes the audit entries and the global rollout
// pause/refresh-batch, then encodes the echoed request.
func (f *dscSettingsFlow) savePut(req *DscSettingsDTO, current store.DscSettings, wasPaused bool, regexVal, nonPersistRegexVal *string, enabling bool) {
	database := f.db
	driver := config.Current.Database.Driver
	if err := store.SaveDscSettings(database, driver, store.DscSettings{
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
		QuarantineEnabled:           *req.QuarantineEnabled,
		SamlAllowMutableNameID:      *req.SamlAllowMutableNameID,
		LegacyImported:              true,
	}); err != nil {
		http.Error(f.w, "Failed to save DSC settings", http.StatusInternalServerError)
		return
	}
	// F2 â€” when the switch was just turned on, recompute membership for ALL
	// active nodes immediately (the monitor does not run when the rollout
	// switch is off, and refreshes a bounded batch per tick): the tagless nodes
	// must be quarantined now, not on a later tick.
	if enabling {
		if err := store.RefreshMembershipCacheAll(database); err != nil {
			http.Error(f.w, "Failed to recompute membership", http.StatusInternalServerError)
			return
		}
	}
	if enabling {
		_ = store.InsertAudit(database, driver, currentUserEmail(f.r, database), "quarantine.enable", "dsc_settings",
			fmt.Sprintf("Quarantine switch enabled (confirm_count=%d)", req.QuarantineConfirmCount),
			auth.ClientIP(f.r, config.Current.WebUI.TrustedProxies))
	}
	if !*req.QuarantineEnabled && current.QuarantineEnabled {
		_ = store.InsertAudit(database, driver, currentUserEmail(f.r, database), "quarantine.disable", "dsc_settings",
			"Quarantine switch disabled", auth.ClientIP(f.r, config.Current.WebUI.TrustedProxies))
	}
	// SEC4/F15 â€” a change to the mutable-NameID escape hatch is audited as a
	// settings update (admin only, enforced at the routing level). Turning it
	// from 1 to 0 does not unbind anyone, but the audit records the change.
	if *req.SamlAllowMutableNameID != current.SamlAllowMutableNameID {
		_ = store.InsertAudit(database, driver, currentUserEmail(f.r, database), "settings.update", "dsc_settings",
			fmt.Sprintf("saml_allow_mutable_nameid set to %v", *req.SamlAllowMutableNameID),
			auth.ClientIP(f.r, config.Current.WebUI.TrustedProxies))
	}
	// Partie B.2: persist the global pause and the membership refresh batch
	// directly (they are NOT part of the DscSettings struct/column list, so
	// they are updated via their own dedicated setters).
	if *req.GroupDeploymentPaused != wasPaused {
		if err := store.SetGroupDeploymentPaused(database, driver, *req.GroupDeploymentPaused); err != nil {
			http.Error(f.w, "Failed to save rollout pause", http.StatusInternalServerError)
			return
		}
		_ = store.InsertAudit(database, driver, currentUserEmail(f.r, database), "rollout.pause", "deployment",
			"Global rollout pause set to true from the DSC settings", auth.ClientIP(f.r, config.Current.WebUI.TrustedProxies))
	}
	if err := store.SetRolloutMembershipRefreshBatch(database, driver, *req.RolloutMembershipRefreshBatch); err != nil {
		http.Error(f.w, "Failed to save membership refresh batch", http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(f.w).Encode(req)
}

// DscSettingsAPIHandler exposes the DSC settings stored in the database
// (dsc_settings table) for read/write: certificate renewal activation, window
// (in days) before expiration, and the re-registration policy for persistent
// nodes. GET returns the current settings; PUT updates them. Admin only
// (filtered at the routing level).
func DscSettingsAPIHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		database := dbConn
		if database == nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		f := &dscSettingsFlow{w: w, r: r, db: database}
		switch r.Method {
		case http.MethodGet:
			f.handleGet()
		case http.MethodPut:
			f.handlePut()
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

// PersistentRuleApplyHandler applies (or tests) the "persistent" name rule:
// marks as persistent all NON-persistent nodes whose name matches the regex
// stored in dsc_settings.persistent_name_regex. The rule only hardens â€” it never
// un-marks a node.
//
// POST /api/v1/dsc/settings/persistent-rule/apply, optional JSON body
// {"dry_run": true|false}. With dry_run=true, the rule is only evaluated
// (no write); otherwise the matching nodes are marked persistent. Admin only
// (filtered at the routing level).
func PersistentRuleApplyHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		database := dbConn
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
			settings, err := store.GetDscSettings(database)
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
		matched, applied, err := store.ApplyPersistentNameRule(database, re, req.DryRun)
		if err != nil {
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}
		if !req.DryRun && applied > 0 {
			actor := currentUserEmail(r, database)
			ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
			_ = store.InsertAudit(database, config.Current.Database.Driver, actor, "agent.persistent_rule_apply", "agent",
				fmt.Sprintf("Applied persistent name rule %q: matched=%d applied=%d", regexStr, matched, applied), ip)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"matched": matched, "applied": applied, "dry_run": req.DryRun})
	}
}

// NonPersistentRuleApplyHandler applies (or tests) the "non-persistent" name rule
// Marks as NON-persistent all persistent nodes whose name matches the regex
// stored in dsc_settings.non_persistent_name_regex. The rule only loosens â€” it
// never marks a node as persistent.
//
// POST /api/v1/dsc/settings/non-persistent-rule/apply, optional JSON body
// {"dry_run": true|false}. With dry_run=true, the rule is only evaluated
// (no write); otherwise the matching nodes are marked non-persistent. Admin only
// (filtered at the routing level).
func NonPersistentRuleApplyHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		database := dbConn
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
			settings, err := store.GetDscSettings(database)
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
		matched, applied, err := store.ApplyNonPersistentNameRule(database, re, req.DryRun)
		if err != nil {
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}
		if !req.DryRun && applied > 0 {
			actor := currentUserEmail(r, database)
			ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
			_ = store.InsertAudit(database, config.Current.Database.Driver, actor, "agent.non_persistent_rule_apply", "agent",
				fmt.Sprintf("Applied non-persistent name rule %q: matched=%d applied=%d", regexStr, matched, applied), ip)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"matched": matched, "applied": applied, "dry_run": req.DryRun})
	}
}
