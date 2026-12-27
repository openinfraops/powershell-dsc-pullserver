package dsc

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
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

// ReregAction is the verdict of applying the re-registration policy of a
// persistent node (#87).
type ReregAction int

const (
	// ReregAllow: the registration is accepted, the normal flow continues.
	ReregAllow ReregAction = iota
	// ReregPending: the identity presented is recorded and changes nothing until
	// an admin approves it.
	ReregPending
	// ReregReject: the registration is refused (HTTP 403).
	ReregReject
	// ReregError: the policy could not be evaluated. Nothing is accepted and the
	// node retries (HTTP 500).
	ReregError
)

// ReregDecision summarizes the verdict of the re-registration policy.
type ReregDecision struct {
	// Action is the verdict (allow / pending / reject / error).
	Action ReregAction
	// Mode is the applied policy mode (deny/approval/proof/window/allow).
	Mode string
	// Outcome is the result recorded in the audit (allowed/denied/pending/...).
	Outcome string
	// OldThumb is the node's previous certificate thumbprint (pre-modification state).
	OldThumb string
}

// ValidReregistrationMode checks that a re-registration policy mode is
// recognized (#87).
func ValidReregistrationMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "deny", "approval", "proof", "window", "allow":
		return true
	}
	return false
}

// ValidRegistrationValidationMode checks that a registration validation mode is
// recognized: "lax" (accept a malformed AgentId / empty NodeName but audit) or
// "strict" (reject with 400). Normalizes case/whitespace like the re-registration
// mode.
func ValidRegistrationValidationMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "lax", "strict":
		return true
	}
	return false
}

// ApplyReregistrationPolicy applies the re-registration policy (#87) to a node,
// persistent or ephemeral. It must be called BEFORE the upsert, so the old
// thumbprint is read in its pre-modification state.
//
// The mode is chosen according to the node's persistence:
//   - persistent node: dsc_settings.reregistration_mode (default deny).
//   - ephemeral node : dsc_settings.ephemeral_reregistration_mode (default approval).
//
// The verdict depends on the mode:
//   - deny    : rejects any re-registration (persistent: default).
//   - approval: records the new identity; the node keeps its current one until an
//     admin approves.
//   - proof   : accepts only if the incoming thumbprint == the previously
//     enrolled thumbprint; otherwise rejects.
//   - window  : accepts only if the time window opened by an admin
//     (agents.reregistration_window_until) is still open; otherwise rejects.
//   - allow   : accepts (reinforced audit + warning at startup).
//
// A new enrollment (unknown agent_id) is not subject to the policy: we allow the
// normal flow. An existing agent_id always is, whatever name it presents. Each affected attempt is audited
// (agent.reregistration) with the old and new thumbprint, the IP address, the
// mode and the outcome.
func ApplyReregistrationPolicy(database *sql.DB, driver, agentId, nodeName, newThumb, ip string, isNewNode bool, regType string) ReregDecision {
	dec := ReregDecision{Action: ReregAllow, Mode: "", Outcome: "not_applicable"}
	if database == nil || isNewNode {
		return dec
	}

	persistent, oldThumb, oldRegType, windowUntil, err := reregistrationState(database, agentId)
	if errors.Is(err, sql.ErrNoRows) {
		// Node not found (race between two requests): there is no identity to
		// protect, the normal flow continues.
		return dec
	}
	if err != nil {
		logs.Errorf("[REREGISTRATION] Error reading the state of agent_id=%s: %v", agentId, err)
		dec.Action = ReregError
		dec.Outcome = "error"
		return dec
	}
	dec.OldThumb = oldThumb

	// A re-registration against an EXISTING agent_id (the URL-selected row) must
	// carry a NodeName. The URL agent_id is attacker-chosen and is NOT covered by
	// the registration MAC (ValidateDSCRegistrationKey signs only bodyHash+date),
	// so an omitted or malformed AgentInformation — producing an empty NodeName —
	// would reach the existing-agent UPDATE and replace the target's certificate
	// binding while skipping the re-registration policy. Fail closed: reject the
	// empty-NodeName attempt on an existing node.
	if strings.TrimSpace(nodeName) == "" {
		dec.Action = ReregReject
		dec.Mode = "rejected"
		dec.Outcome = "empty_node_name"
		auditReregistration(database, driver, agentId, nodeName, oldThumb, newThumb, oldRegType, regType, ip, dec.Mode, dec.Outcome)
		return dec
	}

	// Default mode based on persistence: deny for a persistent node (the safest),
	// approval for an ephemeral node (moved to pending until an admin approves).
	mode := reregistrationModeDefault
	if !persistent {
		mode = ephemeralReregistrationModeDefault
	}
	if settings, sErr := store.GetDscSettings(database); sErr == nil {
		if persistent && ValidReregistrationMode(settings.ReregistrationMode) {
			mode = settings.ReregistrationMode
		} else if !persistent && ValidReregistrationMode(settings.EphemeralReregistrationMode) {
			mode = settings.EphemeralReregistrationMode
		}
	}
	dec.Mode = mode

	sameIdentity := oldThumb != "" && strings.EqualFold(strings.TrimSpace(newThumb), strings.TrimSpace(oldThumb))
	switch mode {
	case reregistrationModeAllow:
		dec.Action = ReregAllow
		dec.Outcome = "allowed"
	case "approval":
		// Same certificate, same identity: there is nothing to approve (see deny).
		if sameIdentity {
			dec.Action = ReregAllow
			dec.Outcome = "allowed_same_identity"
		} else {
			dec.Action = ReregPending
			dec.Outcome = "pending"
		}
	case "proof":
		if sameIdentity {
			dec.Action = ReregAllow
			dec.Outcome = "proof_ok"
		} else {
			dec.Action = ReregReject
			dec.Outcome = "proof_failed"
		}
	case "window":
		if reregWindowOpen(windowUntil, time.Now().UTC()) {
			dec.Action = ReregAllow
			dec.Outcome = "window_open"
		} else {
			dec.Action = ReregReject
			dec.Outcome = "window_closed"
		}
	case "deny":
		// deny blocks an identity TAKEOVER: a re-registration that presents a
		// DIFFERENT certificate thumbprint. A re-registration that keeps the SAME
		// thumbprint is the same identity — the node re-registering with the same
		// certificate, e.g. the companion ReportServerWeb registration when
		// ConfigurationManager==reportserver, or an LCM restart. It is not an
		// identity change, so we accept it (audited as allowed_same_identity).
		// The thumbprint is the ONLY reliable identity signal. The
		// RegistrationMessageType and the source IP do NOT distinguish the two
		// registrations (verified by protocol trace: a real double registration
		// carries the SAME registration_type and the SAME IP), so we do not use
		// them to decide.
		if sameIdentity {
			dec.Action = ReregAllow
			dec.Outcome = "allowed_same_identity"
		} else {
			dec.Action = ReregReject
			dec.Outcome = "denied"
		}
	default: // unknown mode: fail-closed to a strict rejection
		dec.Action = ReregReject
		dec.Outcome = "denied"
	}

	// Audit every re-registration decision, regardless of mode and persistence,
	// so an ephemeral node re-registering freely (mode=allow, the historical
	// behavior) is still observable in the audit trail. No security notification
	// is derived from a successful re-registration (see
	// sensitiveSecurityNotification): only a refused attempt or a failed proof
	// surfaces one.
	auditReregistration(database, driver, agentId, nodeName, oldThumb, newThumb, oldRegType, regType, ip, mode, dec.Outcome)
	// Observability (#87): log the full comparison (stored vs incoming) for every
	// gated decision, INCLUDING the ephemeral-allow case that the audit skips, so
	// a real double registration can be correlated regardless of the mode/audit
	// rules. Temporary; remove once the trace is validated.
	logs.Infof("[REREG][DECISION] node_name=%s agent_id=%s mode=%s outcome=%s certificate_thumbprint %q -> %q registration_type %q -> %q ip=%s persistent=%v",
		nodeName, agentId, mode, dec.Outcome, oldThumb, newThumb, oldRegType, regType, ip, persistent)
	return dec
}

// reregistrationState reads what the policy needs to know about the node before
// it is modified: persistent flag, old thumbprint, old registration type and
// bound of the re-registration window.
func reregistrationState(database *sql.DB, agentId string) (persistent bool, oldThumb, oldRegType string, windowUntil sql.NullString, err error) {
	err = database.QueryRow(`
		SELECT COALESCE(persistent, 0), COALESCE(certificate_thumbprint, ''), COALESCE(reregistration_window_until, ''), COALESCE(registration_type, '')
		FROM agents WHERE agent_id = ?`, agentId).Scan(&persistent, &oldThumb, &windowUntil, &oldRegType)
	return persistent, oldThumb, oldRegType, windowUntil, err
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
	_ = store.InsertAudit(database, driver, NodeActor(agentId), "agent.reregistration", "agent", details, ip)
	logs.Infof("[REREGISTRATION] %s", details)
}
