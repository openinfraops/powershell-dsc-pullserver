package handlers

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
)

// reregistrationModeDefault is the mode applied to persistent nodes when
// dsc_settings does not carry one. deny is the safest: no re-registration of a
// persistent node is accepted without explicit control (#87).
const reregistrationModeDefault = "deny"

// ephemeralReregistrationModeDefault is the mode applied to ephemeral nodes
// (non-persistent) when dsc_settings does not carry one. approval: an ephemeral
// node re-registration is accepted but the node is moved to
// 'pending_reregistration' until an admin approves it. This is the default for
// NEW installations; the operator can tighten or loosen it
// (deny/proof/window/allow).
const ephemeralReregistrationModeDefault = "approval"

// reregistrationModeAllow is the most permissive mode: any re-registration of a
// persistent node is accepted (with reinforced audit).
const reregistrationModeAllow = "allow"

// reregAction is the verdict of applying the re-registration policy of a
// persistent node (#87).
type reregAction int

const (
	// reregAllow: the registration is accepted, the normal flow continues.
	reregAllow reregAction = iota
	// reregPending: the registration is accepted but the node moves to
	// 'pending_reregistration'; its configuration is no longer served until an
	// admin approves it.
	reregPending
	// reregReject: the registration is refused (HTTP 403).
	reregReject
)

// reregDecision summarizes the verdict of the re-registration policy.
type reregDecision struct {
	// action is the verdict (allow / pending / reject).
	action reregAction
	// mode is the applied policy mode (deny/approval/proof/window/allow).
	mode string
	// outcome is the result recorded in the audit (allowed/denied/pending/...).
	outcome string
	// oldThumb is the node's previous certificate thumbprint (pre-modification state).
	oldThumb string
}

// validReregistrationMode checks that a re-registration policy mode is
// recognized (#87).
func validReregistrationMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "deny", "approval", "proof", "window", "allow":
		return true
	}
	return false
}

// validRegistrationValidationMode checks that a registration validation mode is
// recognized: "lax" (accept a malformed AgentId / empty NodeName but audit) or
// "strict" (reject with 400). Normalizes case/whitespace like the re-registration
// mode.
func validRegistrationValidationMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "lax", "strict":
		return true
	}
	return false
}

// applyReregistrationPolicy applies the re-registration policy (#87) to a node,
// persistent or ephemeral. It must be called BEFORE the upsert, so the old
// thumbprint is read in its pre-modification state.
//
// The mode is chosen according to the node's persistence:
//   - persistent node: dsc_settings.reregistration_mode (default deny).
//   - ephemeral node : dsc_settings.ephemeral_reregistration_mode (default approval).
//
// The verdict depends on the mode:
//   - deny    : rejects any re-registration (persistent: default).
//   - approval: accepts but moves the node to 'pending_reregistration'; its
//     configuration is no longer served until an admin approves it.
//   - proof   : accepts only if the incoming thumbprint == the previously
//     enrolled thumbprint; otherwise rejects.
//   - window  : accepts only if the time window opened by an admin
//     (agents.reregistration_window_until) is still open; otherwise rejects.
//   - allow   : accepts (reinforced audit + warning at startup).
//
// A new enrollment (unknown agent_id) or a TEMP migration is not subject to the
// policy: we allow the normal flow. Each affected attempt is audited
// (agent.reregistration) with the old and new thumbprint, the IP address, the
// mode and the outcome.
func applyReregistrationPolicy(database *sql.DB, driver, agentId, nodeName, newThumb, ip string, isNewNode bool, tempAgentID, regType string) reregDecision {
	dec := reregDecision{action: reregAllow, mode: "", outcome: "not_applicable"}
	if database == nil || isNewNode || tempAgentID != "" {
		return dec
	}

	// Read the node's pre-modification state: persistent flag, old thumbprint,
	// current state, re-registration window bound.
	var persistent bool
	var oldThumb, state, oldRegType string
	var windowUntil sql.NullString
	err := database.QueryRow(`
		SELECT persistent, COALESCE(certificate_thumbprint, ''), COALESCE(state, ''), COALESCE(reregistration_window_until, ''), COALESCE(registration_type, '')
		FROM agents WHERE agent_id = ?`, agentId).Scan(&persistent, &oldThumb, &state, &windowUntil, &oldRegType)
	if err != nil {
		// Node not found (race between two requests): let it pass, the upsert
		// flow will create the row.
		return dec
	}
	dec.oldThumb = oldThumb

	// A re-registration against an EXISTING agent_id (the URL-selected row) must
	// carry a NodeName. The URL agent_id is attacker-chosen and is NOT covered by
	// the registration MAC (ValidateDSCRegistrationKey signs only bodyHash+date),
	// so an omitted or malformed AgentInformation — producing an empty NodeName —
	// would reach the existing-agent UPDATE and replace the target's certificate
	// binding while skipping the re-registration policy. Fail closed: reject the
	// empty-NodeName attempt on an existing node.
	if strings.TrimSpace(nodeName) == "" {
		dec.action = reregReject
		dec.mode = "rejected"
		dec.outcome = "empty_node_name"
		auditReregistration(database, driver, agentId, nodeName, oldThumb, newThumb, oldRegType, regType, ip, dec.mode, dec.outcome)
		return dec
	}

	// Default mode based on persistence: deny for a persistent node (the safest),
	// approval for an ephemeral node (moved to pending until an admin approves).
	mode := reregistrationModeDefault
	if !persistent {
		mode = ephemeralReregistrationModeDefault
	}
	if settings, sErr := db.GetDscSettings(database); sErr == nil {
		if persistent && validReregistrationMode(settings.ReregistrationMode) {
			mode = settings.ReregistrationMode
		} else if !persistent && validReregistrationMode(settings.EphemeralReregistrationMode) {
			mode = settings.EphemeralReregistrationMode
		}
	}
	dec.mode = mode

	switch mode {
	case reregistrationModeAllow:
		dec.action = reregAllow
		dec.outcome = "allowed"
	case "approval":
		dec.action = reregPending
		dec.outcome = "pending"
	case "proof":
		if oldThumb != "" && strings.EqualFold(strings.TrimSpace(newThumb), strings.TrimSpace(oldThumb)) {
			dec.action = reregAllow
			dec.outcome = "proof_ok"
		} else {
			dec.action = reregReject
			dec.outcome = "proof_failed"
		}
	case "window":
		if reregWindowOpen(windowUntil, time.Now().UTC()) {
			dec.action = reregAllow
			dec.outcome = "window_open"
		} else {
			dec.action = reregReject
			dec.outcome = "window_closed"
		}
	case "deny":
		// deny blocks an identity TAKEOVER: a re-registration that presents a
		// DIFFERENT certificate thumbprint. A re-registration that keeps the SAME
		// thumbprint is the same identity — the node re-registering with the same
		// certificate, e.g. the companion ReportServerWeb registration when
		// ConfigurationManager==reportserver, or an LCM restart. It is not an
		// identity change, so we accept it (audited as allowed_same_identity).
		//
		// The thumbprint is the ONLY reliable identity signal. The
		// RegistrationMessageType and the source IP do NOT distinguish the two
		// registrations (verified by protocol trace: a real double registration
		// carries the SAME registration_type and the SAME IP), so we do not use
		// them to decide.
		if oldThumb != "" && strings.EqualFold(strings.TrimSpace(newThumb), strings.TrimSpace(oldThumb)) {
			dec.action = reregAllow
			dec.outcome = "allowed_same_identity"
		} else {
			dec.action = reregReject
			dec.outcome = "denied"
		}
	default: // unknown mode: fail-closed to a strict rejection
		dec.action = reregReject
		dec.outcome = "denied"
	}

	// Audit every re-registration decision, regardless of mode and persistence,
	// so an ephemeral node re-registering freely (mode=allow, the historical
	// behavior) is still observable in the audit trail. No security notification
	// is derived from a successful re-registration (see
	// sensitiveSecurityNotification): only a refused attempt or a failed proof
	// surfaces one.
	auditReregistration(database, driver, agentId, nodeName, oldThumb, newThumb, oldRegType, regType, ip, mode, dec.outcome)
	// Observability (#87): log the full comparison (stored vs incoming) for every
	// gated decision, INCLUDING the ephemeral-allow case that the audit skips, so
	// a real double registration can be correlated regardless of the mode/audit
	// rules. Temporary; remove once the trace is validated.
	logs.WriteLogFile(fmt.Sprintf("[REREG][DECISION] node_name=%s agent_id=%s mode=%s outcome=%s certificate_thumbprint %q -> %q registration_type %q -> %q ip=%s persistent=%v",
		nodeName, agentId, mode, dec.outcome, oldThumb, newThumb, oldRegType, regType, ip, persistent))
	return dec
}

// reregWindowOpen determines whether a node's re-registration window is still
// open at instant `now`. A missing or unparsable window is considered closed
// (no fallback re-registration).
func reregWindowOpen(until sql.NullString, now time.Time) bool {
	if !until.Valid || strings.TrimSpace(until.String) == "" {
		return false
	}
	raw := strings.TrimSpace(until.String)
	var t time.Time
	var err error
	for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05.999999999"} {
		if t, err = time.Parse(layout, raw); err == nil {
			break
		}
	}
	if err != nil {
		return false
	}
	return now.Before(t) || now.Equal(t)
}

// auditReregistration records a re-registration attempt of a persistent node:
// old/new thumbprint, IP, mode and outcome. The actor is the node itself
// (node:<agent_id>).
func auditReregistration(database *sql.DB, driver, agentId, nodeName, oldThumb, newThumb, oldRegType, regType, ip, mode, outcome string) {
	details := fmt.Sprintf(
		"Reregistration policy for node_name=%s agent_id=%s: mode=%s outcome=%s certificate_thumbprint %s -> %s registration_type %s -> %s ip=%s",
		nodeName, agentId, mode, outcome, oldThumb, newThumb, oldRegType, regType, ip,
	)
	_ = db.InsertAudit(database, driver, nodeActor(agentId), "agent.reregistration", "agent", details, ip)
	logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] %s", details))
}
