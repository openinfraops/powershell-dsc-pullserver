package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// ---------------------------------------------------------------------------
// Progressive rollout (deployment rings / gate)
// ---------------------------------------------------------------------------

// Gate states (group_gate.state) and gate event actions (group_gate_events).
const (
	GateStateOpen       = "open"
	GateStateClosed     = "closed"
	GateStateForcedOpen = "forced_open"
	GateStateFrozen     = "frozen"
	GateStateManualWait = "manual_wait"
	GateStateError      = "error"
	// GateStatePaused is not persisted: it is the pull-time decision a global
	// pause yields (B.2). The monitor keeps computing the real state; the pull
	// applies pause on top, so the UI can display the real state too.
	GateStatePaused = "paused"
)

const (
	GateEventOpen       = "open"
	GateEventUnfreeze   = "unfreeze"
	GateEventClosed     = "closed"
	GateEventForceOpen  = "force_open"
	GateEventFreeze     = "freeze"
	GateEventAutoFrozen = "auto_frozen"
	GateEventManualOpen = "manual_open"
	// GateEventApprovalRevoked records an administrator undoing a manual
	// promotion approval (item 6), so the history shows a recall distinctly from
	// a freeze or a force.
	GateEventApprovalRevoked = "approval_revoked"
)

// Sentinels returned by the manual-promotion approve/undo paths so the API maps
// a precondition failure to 409 (and not a 500). A ring is only approvable when
// a fresh evaluation returns manual_wait (item 6).
var (
	// ErrGateNotManualWait is returned by ApproveGroupGate when the ring is not
	// currently waiting for a manual approval (dependencies unmet, frozen,
	// paused, gated off, or already opened/approved).
	ErrGateNotManualWait = errors.New("gate is not waiting for manual approval")
	// ErrGateNoActiveApproval is returned by UndoApprovalGroupGate when there is
	// no approval for the ring's current version to undo.
	ErrGateNoActiveApproval = errors.New("no active approval to undo")
	// ErrGatePublishedMeanwhile is returned when a configuration was published
	// while an administrator released a ring: the release would cover a version
	// that was not on screen.
	ErrGatePublishedMeanwhile = errors.New("a configuration was published meanwhile, check the ring and try again")
	// ErrGateEmptyRing is returned by ApproveGroupGate when the ring has no node:
	// such an approval covers nothing and ends with the first node that arrives.
	ErrGateEmptyRing = errors.New("the ring has no node to release")
	// errRingVersion reports that the members of a ring could not be read.
	errRingVersion = errors.New("the ring version could not be computed")
)

// ApprovalServedError is returned by UndoApprovalGroupGate when at least one node
// of the ring has already been served the current version since the approval, so
// the release cannot be recalled. The count lets the API tell the operator how
// many nodes are affected.
type ApprovalServedError struct {
	Count int
}

func (e *ApprovalServedError) Error() string {
	return fmt.Sprintf("%d node(s) already served this version since approval", e.Count)
}

// EmptyDependency policy values (group_rollout_policy.empty_dependency).
const (
	// EmptyDependencyDefault blocks the dependent ring when an upstream ring has
	// no active member (an empty ring is never silently considered satisfied).
	EmptyDependencyDefault = "block"
	// EmptyDependencyOpen treats an empty upstream ring as satisfied (opt-out for
	// operators who deliberately use an empty ring).
	EmptyDependencyOpen = "open"
)

// RolloutPolicy is the per-group rollout configuration (group_rollout_policy).
// A missing row yields the defaults.
type RolloutPolicy struct {
	GroupID             int64
	GateEnabled         bool
	PromotionMode       string // "automatic" | "manual"
	PromotionPercent    float64
	FailureTolerancePct float64
	ObservationMinutes  int
	// EmptyDependency controls how a dependency (upstream ring) with NO active
	// member is treated. "block" (default) closes the dependent ring until the
	// upstream ring actually has an active, validated member (an empty ring is
	// never silently considered satisfied — a rule typo or all-maintenance ring
	// must not release a version); "open" treats an empty upstream ring as
	// satisfied (opt-out for operators who deliberately use an empty ring).
	EmptyDependency string // "block" | "open"
}

// GroupGate is the materialized gate state for a group (group_gate).
type GroupGate struct {
	GroupID int64
	State   string
	Version string
	// ConfigRevision is the global configuration revision (dsc_settings
	// .config_revision) at which this decision was computed. The pull path
	// compares it to the current revision to reject a decision that predates a
	// published configuration version (R10) at O(1) cost, instead of recomputing
	// the ring's version per pull.
	ConfigRevision   int64
	Percent          float64
	AppliedMembers   int
	ValidatedMembers int
	TotalMembers     int
	BlockingGroupID  *int64
	BlockingReason   string
	MissingNodes     string
	ForcedVersion    string
	ForcedBy         string
	ForcedReason     string
	ForcedAt         string
	FrozenManually   bool
	// DeployingVersion is the version of the deployment window currently pinned
	// (Partie B.1). Empty = no open window (live membership is used).
	DeployingVersion string
	// Approved* record a manual promotion approval (item 6). An approval is
	// version-scoped: it applies only while ApprovedVersion equals the ring's
	// current version, and it is distinct from the emergency forced_* columns
	// (force bypasses unmet dependencies; approval only releases a ring that is
	// already waiting for manual approval). Empty ApprovedVersion = no approval.
	ApprovedVersion string
	ApprovedBy      string
	ApprovedAt      string
	ApprovedReason  string
	UpdatedAt       string
}

// GateEvent is one entry of the append-only gate history (group_gate_events).
type GateEvent struct {
	ID        int64
	GroupID   int64
	Action    string
	Reason    string
	Actor     string
	Version   string
	Percent   float64
	CreatedAt string
}

// GateDecision is the outcome of EvaluateGate for a single node.
type GateDecision struct {
	Blocked   bool
	State     string
	Reason    string
	GroupName string
	Percent   float64
	// Outdated reports a decision that is refused only because the configuration
	// revision changed since it was computed: a new evaluation settles it.
	Outdated bool
	// ManualFreeze reports a ring held by an administrator's freeze, as opposed to an
	// automatic one.
	ManualFreeze bool
	// approval is the manual approval that opened the ring, to store with the decision.
	approval ringApproval
}

// checksumExecer is satisfied by both *sql.DB and *sql.Tx, so the checksum
// lookup (and its lazy repair) can run on the report transaction or on the
// direct database handle without duplicating the logic.
type checksumExecer interface {
	QueryRow(query string, args ...interface{}) *sql.Row
	Exec(query string, args ...interface{}) (sql.Result, error)
}

// currentChecksumForConfig returns the sha256 hex of the current MOF for a
// configuration name, or "" when the configuration does not exist. It reads the
// stored mof_sha256 column (item 8) so the blob is not re-read and re-hashed on
// every gate evaluation and node poll; a NULL/empty column is lazily repaired
// from the blob (once — the repair writes the column back).
func currentChecksumForConfig(database *sql.DB, configName string) string {
	if strings.TrimSpace(configName) == "" {
		return ""
	}
	return currentChecksumForConfigExec(database, configName)
}

// currentChecksumForConfigTx is currentChecksumForConfig scoped to an existing
// transaction, so a report step that needs the target checksum reads it in the
// SAME transaction that will record the applied state (a target that changed
// between the parsing of the report and the update therefore does not leak into
// the decision).
func currentChecksumForConfigTx(tx *sql.Tx, configName string) string {
	if strings.TrimSpace(configName) == "" {
		return ""
	}
	return currentChecksumForConfigExec(tx, configName)
}

// currentChecksumForConfigExec reads mof_sha256 from configuration_model (by
// lower-cased name) and returns it; when the column is NULL/empty it reads the
// blob once, hashes it with the single MofSHA256 helper, writes it back and
// logs a single warn. The hash is returned even if the write-back fails so the
// caller never re-reads the blob again on the same evaluation.
func currentChecksumForConfigExec(q checksumExecer, configName string) string {
	var stored sql.NullString
	if err := q.QueryRow(`SELECT mof_sha256 FROM configuration_model WHERE LOWER(name) = LOWER(?)`, configName).Scan(&stored); err != nil {
		return ""
	}
	if stored.Valid && stored.String != "" {
		return stored.String
	}
	return repairMofSHA256(q, configName)
}

// repairMofSHA256 computes and persists mof_sha256 for a configuration whose
// column is NULL/empty (a row created before item 8, or a write path that was
// missed). It is the lazy safety net of the item-8 backfill.
func repairMofSHA256(q checksumExecer, configName string) string {
	var id int64
	var mof []byte
	if err := q.QueryRow(`SELECT id, mof_file FROM configuration_model WHERE LOWER(name) = LOWER(?)`, configName).Scan(&id, &mof); err != nil {
		return ""
	}
	h := MofSHA256(mof)
	if _, err := q.Exec(`UPDATE configuration_model SET mof_sha256 = ? WHERE id = ? AND (mof_sha256 IS NULL OR mof_sha256 = '')`, h, id); err != nil {
		return h
	}
	logs.Warnf("mof_sha256 missing for configuration %s, repaired", configName)
	return h
}

// configApplyState derives the deployment status of a node from the checksum it
// just reported versus the current target. It is the single source of truth for
// the applied|pending|failed|unknown transition (see the 0003 migration header):
//   - reported == target and report OK        -> applied
//   - reported == target and report not OK    -> failed
//   - reported != target (or no target)       -> pending (a Success for an older
//     MOF must NOT move a node away from pending)
//   - no configuration linked (no target)     -> unknown
func configApplyState(reportedChecksum, target string, reportedOK bool) string {
	if strings.TrimSpace(target) == "" {
		return ConfigApplyStateUnknown
	}
	if strings.EqualFold(strings.TrimSpace(reportedChecksum), target) {
		if reportedOK {
			return ConfigApplyStateApplied
		}
		return ConfigApplyStateFailed
	}
	return ConfigApplyStatePending
}

// AgentConfigName returns the configuration name a node is bound to: its first
// linked configuration, or its node name as the fallback (the same fallback the
// GetDscAction path uses). Exported wrapper used by SendReport to record the
// applied configuration.
func AgentConfigName(database *sql.DB, agentID string) string {
	return agentConfigName(database, agentID)
}

// AgentConfigNameTx is AgentConfigName inside a transaction. A transaction that wrote
// the row of the node must use it: another connection would wait for that transaction
// on SQL Server, which waits for the answer.
func AgentConfigNameTx(tx *sql.Tx, agentID string) string {
	return agentConfigNameExec(tx, agentID)
}

// agentConfigName returns the configuration name a node is bound to: its first
// linked configuration, or its node name as the fallback (the same fallback the
// GetDscAction path uses).
func agentConfigName(database *sql.DB, agentID string) string {
	return agentConfigNameExec(database, agentID)
}

// agentConfigNameExec is agentConfigName on a database handle or a transaction.
func agentConfigNameExec(database checksumExecer, agentID string) string {
	var name string
	// The "first linked configuration" is a row-limit query: LIMIT 1 on SQLite,
	// TOP 1 on SQL Server (no LIMIT keyword in T-SQL).
	cfgQuery := `SELECT configuration_name FROM agent_configurations WHERE agent_id = ? ORDER BY configuration_name LIMIT 1`
	if isMSSQL() {
		cfgQuery = `SELECT TOP 1 configuration_name FROM agent_configurations WHERE agent_id = ? ORDER BY configuration_name`
	}
	if err := database.QueryRow(cfgQuery, agentID).Scan(&name); err == nil && name != "" {
		return name
	}
	var nodeName string
	if err := database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID).Scan(&nodeName); err == nil && nodeName != "" {
		return nodeName
	}
	return ""
}

// groupMember is a single active member used for the gate progress computation.
type groupMember struct {
	AgentID  string
	NodeName string
}

// activeGroupMembers returns the nodes that belong to a group and are eligible
// for a rollout: enrolled, not in the trash and not in maintenance. Maintenance,
// trashed and pre-enrolled nodes are excluded from both the denominator and the
// numerator (so a ring never hangs on a node that is deliberately frozen, gone,
// or simply not enrolled yet).
func activeGroupMembers(database *sql.DB, groupID int64) ([]groupMember, error) {
	return listRingMembers(database, groupID, false)
}

// listRingMembers returns the members of a ring that are neither in the trash nor
// in maintenance. With forVersion, pre-enrolled nodes and nodes in maintenance are
// included: they never count for progression, but they must stay part of the ring
// version so that an enrolment or a maintenance does not look like a new version
// (see currentGroupVersion).
func listRingMembers(database *sql.DB, groupID int64, forVersion bool) ([]groupMember, error) {
	assigns, err := ListGroupMembers(database, groupID)
	if err != nil {
		return nil, err
	}
	var out []groupMember
	for _, a := range assigns {
		var deletedAt, maintenance interface{}
		var state string
		found, err := QueryOptional(database.QueryRow(`SELECT deleted_at, maintenance, COALESCE(state, '') FROM agents WHERE agent_id = ?`, a.AgentID), &deletedAt, &maintenance, &state)
		if err != nil {
			// Fail closed: a member we cannot read must not be counted as healthy
			// (that would let a gate open too early on a deleted/in-maintenance
			// node whose read failed).
			return nil, fmt.Errorf("gate progress: read agent %s: %w", a.AgentID, err)
		}
		if !found {
			continue
		}
		if deletedAt != nil {
			continue
		}
		if m, ok := maintenance.(bool); ok && m && !forVersion {
			continue
		}
		if m, ok := maintenance.(int64); ok && m != 0 && !forVersion {
			continue
		}
		if !forVersion && !agentEnrolled(state) {
			continue
		}
		out = append(out, groupMember{AgentID: a.AgentID, NodeName: a.NodeName})
	}
	return out, nil
}

// GroupProgress is the computed rollout state of a group: how many active,
// ENROLLED members have consumed (applied) the current version and how many
// validated it (applied AND last report Success).
type GroupProgress struct {
	Total     int
	Applied   int
	Validated int
	Failed    int
	Missing   []string
	// NotEnrolled is the number of members that are skipped by the progression
	// maths because they are pre-enrolled (state waiting_for_registration or the
	// legacy pending_enroll). A pre-enrolled node never reports, so it must not
	// lower the promotion ratio or keep a downstream ring closed. The ring list
	// / detail show it as "N pre-enrolled (not counted)"; it is never part of
	// Missing or of a blocking reason's "awaiting" list.
	NotEnrolled int
	// NotEnrolledNames lists the pre-enrolled member names (admin only in the
	// API, mirroring the missing_nodes field).
	NotEnrolledNames []string
	// AwaitingFirstReport is the number of newly registered members that have not
	// reported a configuration yet (see awaitingFirstReport). Like NotEnrolled, they
	// are left out of Total and Missing.
	AwaitingFirstReport int
	// AwaitingFirstReportNames lists their names (admin only in the API).
	AwaitingFirstReportNames []string
}

// firstReportGrace is how long a newly registered node may stay out of the ring
// progression without having reported a configuration. After that it counts like
// any other member, so a node that never reports blocks the next rings and is
// named in the reason instead of being forgotten.
const firstReportGrace = 24 * time.Hour

// awaitingFirstReport reports whether a node has just registered and has not
// reported any configuration yet, whether a success or a failure. It has had no
// chance to validate the version, so it must not close the rings that follow.
func awaitingFirstReport(state, appliedChecksum string, hasError bool, registeredAt string) bool {
	if !strings.EqualFold(strings.TrimSpace(state), "pending_apply") || appliedChecksum != "" || hasError {
		return false
	}
	ts, ok := parseDBTimeString(registeredAt)
	return ok && time.Since(ts) < firstReportGrace
}

// enrolledStateSQL is the SQL fragment that selects ENROLLED agents. It is the
// single "enrolled" predicate used in the aggregated queries, and must stay in
// sync with agentEnrolled (the Go equivalent) so the two cannot diverge. A node
// is not enrolled when it is pre-enrolled (state waiting_for_registration, the
// TEMP-* identity, or the legacy pending_enroll). A node in
// pending_reregistration WAS enrolled before and still counts (blocking is the
// safe side).
const enrolledStateSQL = `LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll')`

// agentEnrolled reports whether a node is enrolled (registered) and therefore
// counts for ring progression. It is the Go equivalent of enrolledStateSQL: a
// pre-enrolled node (waiting_for_registration or the legacy pending_enroll) is
// NOT enrolled. A pending_reregistration node was enrolled before and still
// counts (blocking is the safe side). This is the single source of truth used by
// activeGroupMembers and computeGroupProgressAggregated.
func agentEnrolled(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "waiting_for_registration", "pending_enroll":
		return false
	default:
		return true
	}
}

// computeGroupProgress evaluates how far a group has rolled out. "applied"
// means the member has consumed the current version (applied_config_checksum ==
// current); "validated" additionally requires the last report to be Success.
//
// It uses the aggregated per-ring query over the cached membership
// (agents.effective_group_id), so progress is one query per ring plus one
// checksum per distinct configuration (instead of the former per-member N+1).
// The cached membership is maintained by the monitor (refreshMembershipCache).
func computeGroupProgress(database *sql.DB, groupID int64) (GroupProgress, error) {
	return computeGroupProgressAggregated(database, groupID)
}

// computeGroupProgressAggregated computes a ring's progress with a single query
// over the cached membership, aggregating in Go (the current checksum is computed
// once per distinct configuration). It reproduces computeGroupProgress semantics:
// active (non-deleted, not-maintenance) members only; "applied" means the applied
// checksum equals the current one; "validated" additionally needs the last report
// Success; a member without a configuration is reported as missing.
//
// When a version-scoped deployment window (Partie B.1) is open for the ring's
// current version, the denominator is the pinned member set
// (ring_deployment_members), so a node added/removed during the roll does not
// change the promotion ratio. Otherwise it uses the live cached membership
// (agents.effective_group_id).
func computeGroupProgressAggregated(database *sql.DB, groupID int64) (GroupProgress, error) {
	var p GroupProgress
	version, pinned, err := deploymentWindowActive(database, groupID)
	if err != nil {
		return p, err
	}
	query := `
		SELECT a.agent_id, a.node_name,
		       COALESCE(ac.configuration_name, ''),
		       COALESCE(a.applied_config_checksum, ''),
		       COALESCE(a.served_config_checksum, ''),
		       COALESCE(a.state, ''),
		       CASE WHEN COALESCE(a.has_error_last_report, 0) = 1 THEN 1 ELSE 0 END,
		       ` + gateTimeExpr(currentDriver(), "a.registered_at") + `
		FROM agents a
		LEFT JOIN agent_configurations ac ON ac.agent_id = a.agent_id
			AND ac.configuration_name = (SELECT MIN(ac2.configuration_name) FROM agent_configurations ac2 WHERE ac2.agent_id = a.agent_id)
		WHERE a.deleted_at IS NULL AND COALESCE(a.maintenance, 0) = 0`
	args := []interface{}{}
	if pinned {
		query += ` AND a.agent_id IN (SELECT agent_id FROM ring_deployment_members WHERE group_id = ? AND version = ?)`
		args = append(args, groupID, version)
	} else {
		query += ` AND a.effective_group_id = ?`
		args = append(args, groupID)
	}
	rows, err := database.Query(query, args...)
	if err != nil {
		return p, err
	}
	// Collect the rows first and close the cursor before running any nested query
	// (the checksum lookup below), so a single-connection pool never deadlocks.
	type memberInput struct {
		agentID, nodeName, configName, appliedChecksum, servedChecksum, state, registeredAt string
		hasError                                                                            int
	}
	var members []memberInput
	for rows.Next() {
		var m memberInput
		if err := rows.Scan(&m.agentID, &m.nodeName, &m.configName, &m.appliedChecksum, &m.servedChecksum, &m.state, &m.hasError, &m.registeredAt); err != nil {
			rows.Close()
			return p, err
		}
		members = append(members, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return p, err
	}
	rows.Close()

	// current cache per config name, computed once per distinct configuration.
	current := map[string]string{}
	for _, m := range members {
		nodeName, configName, appliedChecksum, state := m.nodeName, m.configName, m.appliedChecksum, m.state
		// A pre-enrolled node never reports, so it must not lower the promotion
		// ratio or keep a downstream ring closed. Count it separately and skip it
		// from Total/Applied/Validated/Failed/Missing (spec, item 5).
		if !agentEnrolled(state) {
			p.NotEnrolled++
			if nodeName != "" {
				p.NotEnrolledNames = append(p.NotEnrolledNames, nodeName)
			}
			continue
		}
		if awaitingFirstReport(state, appliedChecksum, m.hasError == 1, m.registeredAt) {
			p.AwaitingFirstReport++
			if nodeName != "" {
				p.AwaitingFirstReportNames = append(p.AwaitingFirstReportNames, nodeName)
			}
			continue
		}
		p.Total++
		// agentConfigName falls back to the node name when no configuration is
		// linked; mirror that here.
		if strings.TrimSpace(configName) == "" {
			configName = nodeName
		}
		cs, ok := current[configName]
		if !ok {
			// A read error is not "no configuration": the failures of the ring would not be
			// counted, and a ring that froze by itself would open.
			if cs, err = configurationChecksum(database, configName); err != nil {
				return p, err
			}
			current[configName] = cs
		}
		if cs == "" {
			// No configuration exists yet: the node cannot be validated.
			p.Missing = append(p.Missing, nodeName)
			continue
		}
		applied := appliedChecksum != "" && strings.EqualFold(appliedChecksum, cs)
		if applied {
			p.Applied++
		}
		// The outcome is read from the last report, not from state = Success: a
		// publication, a revert or a poll rewrites state without any new report.
		if applied && m.hasError == 0 && !strings.EqualFold(state, "Failure") && !strings.EqualFold(state, "pending_reregistration") {
			p.Validated++
		} else {
			p.Missing = append(p.Missing, nodeName)
		}
		// Only a failure of the current version counts. A ring held back keeps
		// reporting the failure of the previous version; counting it would freeze
		// the ring for good, since a frozen node cannot fetch the correction.
		if strings.EqualFold(state, "Failure") && (applied || strings.EqualFold(m.servedChecksum, cs)) {
			p.Failed++
		}
	}
	return p, nil
}

// ComputeGroupProgress is the exported wrapper for computeGroupProgress, used by
// the API / tracking screen.
func ComputeGroupProgress(database *sql.DB, groupID int64) (GroupProgress, error) {
	return computeGroupProgress(database, groupID)
}

// rolloutEnabled reports whether the global "deploy by group" master switch
// (dsc_settings.group_deployment_enabled) is on. It distinguishes a schema that
// does not yet have the rollout feature (missing table/column, i.e. a legacy
// database) from a real evaluation error (connectivity, deadlock, pool
// exhaustion): the former is "off" (legacy behaviour), the latter is surfaced so
// a safety gate can fail CLOSED instead of releasing a new version.
func rolloutEnabled(database *sql.DB) (bool, error) {
	var enabled bool
	err := database.QueryRow(`SELECT COALESCE(group_deployment_enabled, 0) FROM dsc_settings WHERE id = 1`).Scan(&enabled)
	if err != nil {
		if isMissingTable(err) || isMissingColumn(err) {
			return false, nil
		}
		return false, err
	}
	return enabled, nil
}

// isMissingColumn reports whether err is the "column does not exist" error from
// the embedded database (SQLite "no such column", MSSQL "invalid column name"),
// i.e. a schema that predates the column/feature rather than a runtime failure.
func isMissingColumn(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such column") || strings.Contains(msg, "invalid column name")
}

// gateErrorDecision builds a FAIL-CLOSED decision for a gate evaluation error.
// A safety gate must never open on an evaluation error: a transient database
// failure (timeout, deadlock, pool exhaustion) must not release a new version to
// a ring that should still be waiting. It returns Blocked with the dedicated
// "error" state and a reason, and logs the error. The rolling monitor raises a
// single tray alert per ring on the transition into this state (never per pull).
func gateErrorDecision(groupName, context string, err error) GateDecision {
	logs.Warnf("[ROLLOUT] Gate evaluation error for group %q (%s): %v", groupName, context, err)
	return GateDecision{Blocked: true, State: GateStateError, GroupName: groupName,
		Reason: fmt.Sprintf("gate evaluation error (%s): %v", context, err)}
}

// RolloutSwitch reads the global "deploy by group" master switch. Unlike
// RolloutEnabled, it returns the error, for a caller that must not take it for "off".
func RolloutSwitch(database *sql.DB) (bool, error) { return rolloutEnabled(database) }

// RolloutEnabled reports whether the global "deploy by group" master switch is
// on. Exported wrapper for the handlers. On a real evaluation error it returns
// false (the callers must not treat a failure to read the switch as "off").
func RolloutEnabled(database *sql.DB) bool {
	enabled, err := rolloutEnabled(database)
	if err != nil {
		logs.Warnf("[ROLLOUT] Failed to read rollout master switch: %v", err)
		return false
	}
	return enabled
}

// quarantineEnabled reports whether node quarantine is active (F2). A missing
// table/column in a legacy database means "off": the quarantine feature is not
// present, so a node with no tag is served as an Orphan (exactly as before
// 2.0.0). Any other error is surfaced so callers can fail closed.
func quarantineEnabled(database *sql.DB) (bool, error) {
	var enabled bool
	err := database.QueryRow(`SELECT COALESCE(quarantine_enabled, 0) FROM dsc_settings WHERE id = 1`).Scan(&enabled)
	if err != nil {
		if isMissingTable(err) || isMissingColumn(err) {
			return false, nil
		}
		return false, err
	}
	return enabled, nil
}

// QuarantineEnabled reports whether node quarantine is active (F2). Exported
// wrapper for the handlers/UI. On a real evaluation error it returns false
// (callers must not treat a failure to read the switch as "off").
func QuarantineEnabled(database *sql.DB) bool {
	on, err := quarantineEnabled(database)
	if err != nil {
		logs.Warnf("[ROLLOUT] Failed to read quarantine switch: %v", err)
		return false
	}
	return on
}

// The batch has no effect since 2.0.2: the monitor refreshes every node at each pass. The
// setting is kept for the clients of the API.
//
// defaultMembershipRefreshBatch is the per-tick membership cache batch used when
// dsc_settings.rollout_membership_refresh_batch is NULL (legacy database) or
// invalid. Stored in the database so an operator can tune it live without a
// redeploy; the default keeps a large fleet bounded per monitor tick.
const defaultMembershipRefreshBatch = 1000

// RolloutMembershipRefreshBatch returns the per-tick membership refresh batch
// (dsc_settings.rollout_membership_refresh_batch), falling back to
// defaultMembershipRefreshBatch when the value is NULL/<=0 or the column does not
// exist (a legacy database).
func RolloutMembershipRefreshBatch(database *sql.DB) int {
	var batch sql.NullInt64
	err := database.QueryRow(`SELECT rollout_membership_refresh_batch FROM dsc_settings WHERE id = 1`).Scan(&batch)
	if err != nil {
		return defaultMembershipRefreshBatch
	}
	if !batch.Valid || batch.Int64 <= 0 {
		return defaultMembershipRefreshBatch
	}
	return int(batch.Int64)
}

// SetRolloutMembershipRefreshBatch stores the per-tick membership refresh batch.
// It is best-effort on a legacy database that does not yet have the column.
func SetRolloutMembershipRefreshBatch(database *sql.DB, driver string, batch int) error {
	if batch <= 0 {
		batch = defaultMembershipRefreshBatch
	}
	_, err := database.Exec(`UPDATE dsc_settings SET rollout_membership_refresh_batch = ? WHERE id = 1`, batch)
	if err != nil && isMissingColumn(err) {
		return nil
	}
	return err
}

// groupDeploymentPaused reads the global deploy-by-group pause flag. It reports
// false on a missing column/row (legacy database) rather than a hard error, so a
// legacy DB is never accidentally treated as paused.
func groupDeploymentPaused(database *sql.DB) (bool, error) {
	var paused bool
	err := database.QueryRow(`SELECT COALESCE(group_deployment_paused, 0) FROM dsc_settings WHERE id = 1`).Scan(&paused)
	if err != nil {
		if isMissingColumn(err) {
			return false, nil
		}
		return false, err
	}
	return paused, nil
}

// RolloutPauseSwitch reads the global pause. An error must not be taken for "not paused".
func RolloutPauseSwitch(database *sql.DB) (bool, error) { return groupDeploymentPaused(database) }

// SetGroupDeploymentPaused sets the global deploy-by-group pause flag. When
// paused, the rollout is suspended for every ring (a clean stop) without opening
// the gate or clearing the membership.
func SetGroupDeploymentPaused(database *sql.DB, driver string, paused bool) error {
	v := 0
	if paused {
		v = 1
	}
	_, err := database.Exec(`UPDATE dsc_settings SET group_deployment_paused = ? WHERE id = 1`, v)
	if err != nil && isMissingColumn(err) {
		// Legacy database without the pause column yet: best-effort (the rollout
		// feature is not provisioned there).
		return nil
	}
	return err
}

// ReportChecksum returns the first CurrentChecksum found across a DSC report's
// StatusData entries. This is the configuration version the node reports as
// applied, and is used to promote a node to the "applied" state.
func ReportChecksum(statusData []string) string {
	for _, entry := range statusData {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(entry), &m); err != nil {
			continue
		}
		if cs := mapString(m, "CurrentChecksum"); cs != "" {
			return cs
		}
	}
	return ""
}

// GetRolloutPolicy reads the rollout policy for a group, returning defaults when
// no row exists (or the group is not gated at all).
func GetRolloutPolicy(database *sql.DB, groupID int64) (RolloutPolicy, error) {
	p := RolloutPolicy{GroupID: groupID, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10, EmptyDependency: EmptyDependencyDefault}
	// gate_enabled is INTEGER on SQLite but BIT on SQL Server, so it must be
	// scanned into a driver-neutral type (sql.NullBool accepts both bool and
	// int64) rather than an int, which SQL Server rejects (the go-mssqldb driver
	// returns BIT as a Go bool). Same pattern as GetGroupRule.
	var gateEnabled sql.NullBool
	var mode, emptyDep string
	var promoPct, failPct float64
	var obs int
	err := database.QueryRow(`SELECT gate_enabled, promotion_mode, promotion_percent, failure_tolerance_percent, observation_minutes, COALESCE(empty_dependency, ?) FROM group_rollout_policy WHERE group_id = ?`,
		EmptyDependencyDefault, groupID).Scan(&gateEnabled, &mode, &promoPct, &failPct, &obs, &emptyDep)
	if err != nil {
		if err == sql.ErrNoRows {
			return p, nil
		}
		return p, err
	}
	p.GateEnabled = gateEnabled.Bool
	if mode == "manual" {
		p.PromotionMode = "manual"
	}
	if promoPct > 0 && promoPct <= 100 {
		p.PromotionPercent = promoPct
	}
	if failPct >= 0 {
		p.FailureTolerancePct = failPct
	}
	p.ObservationMinutes = obs
	p.EmptyDependency = normalizeEmptyDependency(emptyDep)
	return p, nil
}

func normalizeEmptyDependency(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "open":
		return EmptyDependencyOpen
	default:
		return EmptyDependencyDefault
	}
}

// SaveRolloutPolicy upserts a group's rollout policy.
func SaveRolloutPolicy(database *sql.DB, driver string, p RolloutPolicy) error {
	now := NowValue(driver)
	gateEnabled := 0
	if p.GateEnabled {
		gateEnabled = 1
	}
	if p.PromotionMode == "" {
		p.PromotionMode = "automatic"
	}
	if p.PromotionPercent <= 0 || p.PromotionPercent > 100 {
		p.PromotionPercent = 100
	}
	p.EmptyDependency = normalizeEmptyDependency(p.EmptyDependency)
	if IsMSSQL(driver) {
		_, err := database.Exec(`MERGE group_rollout_policy AS t
USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
WHEN MATCHED THEN UPDATE SET gate_enabled = ?, promotion_mode = ?, promotion_percent = ?, failure_tolerance_percent = ?, observation_minutes = ?, empty_dependency = ?, updated_at = ?
WHEN NOT MATCHED THEN INSERT (group_id, gate_enabled, promotion_mode, promotion_percent, failure_tolerance_percent, observation_minutes, empty_dependency, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?);`,
			p.GroupID, gateEnabled, p.PromotionMode, p.PromotionPercent, p.FailureTolerancePct, p.ObservationMinutes, p.EmptyDependency, now,
			p.GroupID, gateEnabled, p.PromotionMode, p.PromotionPercent, p.FailureTolerancePct, p.ObservationMinutes, p.EmptyDependency, now)
		return err
	}
	_, err := database.Exec(`INSERT INTO group_rollout_policy (group_id, gate_enabled, promotion_mode, promotion_percent, failure_tolerance_percent, observation_minutes, empty_dependency, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(group_id) DO UPDATE SET gate_enabled = excluded.gate_enabled, promotion_mode = excluded.promotion_mode, promotion_percent = excluded.promotion_percent, failure_tolerance_percent = excluded.failure_tolerance_percent, observation_minutes = excluded.observation_minutes, empty_dependency = excluded.empty_dependency, updated_at = ?`,
		p.GroupID, gateEnabled, p.PromotionMode, p.PromotionPercent, p.FailureTolerancePct, p.ObservationMinutes, p.EmptyDependency, now, now)
	return err
}

// gateTimeExpr returns the SELECT projection for a timestamp column so it reads
// back as either "" (NULL) or a uniform "2006-01-02 15:04:05" string. A plain
// COALESCE to an empty string on a SQL Server DATETIME2 column yields
// 1900-01-01 (and scanning a time.Time into a string was non-deterministic), so
// only the MSSQL variant needs an explicit NVARCHAR projection.
func gateTimeExpr(driver, col string) string {
	if IsMSSQL(driver) {
		return "COALESCE(CONVERT(NVARCHAR(19), " + col + ", 120), '')"
	}
	return "COALESCE(" + col + ", '')"
}

// GetGroupGate reads the materialized gate state, or a default open gate when
// no row exists yet.
func GetGroupGate(database *sql.DB, groupID int64) (GroupGate, error) {
	driver := currentDriver()
	var g GroupGate
	tm := func(col string) string { return gateTimeExpr(driver, col) }
	err := database.QueryRow(`SELECT group_id, state, COALESCE(version, ''), COALESCE(config_revision, 0), COALESCE([percent], 100), COALESCE(applied_members, 0), COALESCE(validated_members, 0), COALESCE(total_members, 0), blocking_group_id, COALESCE(blocking_reason, ''), COALESCE(missing_nodes, ''), COALESCE(forced_version, ''), COALESCE(forced_by, ''), COALESCE(forced_reason, ''), `+tm("forced_at")+`, COALESCE(frozen_manually, 0), COALESCE(deploying_version, ''), COALESCE(approved_version, ''), COALESCE(approved_by, ''), `+tm("approved_at")+`, COALESCE(approved_reason, ''), `+tm("updated_at")+`
		FROM group_gate WHERE group_id = ?`, groupID).Scan(
		&g.GroupID, &g.State, &g.Version, &g.ConfigRevision, &g.Percent, &g.AppliedMembers, &g.ValidatedMembers, &g.TotalMembers,
		&g.BlockingGroupID, &g.BlockingReason, &g.MissingNodes, &g.ForcedVersion, &g.ForcedBy, &g.ForcedReason, &g.ForcedAt, &g.FrozenManually, &g.DeployingVersion, &g.ApprovedVersion, &g.ApprovedBy, &g.ApprovedAt, &g.ApprovedReason, &g.UpdatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return GroupGate{GroupID: groupID, State: GateStateOpen, Percent: 100}, nil
		}
		return g, err
	}
	return g, nil
}

// SetAgentServedConfig records the configuration name + checksum a node was
// served in the last GetDscAction (the optimistic "in flight" value). It also
// stamps served_at so the manual-promotion undo (item 6) can tell whether a node
// was served the current version after the approval (and thus whether the
// release can still be recalled).
//
// Serving a new version ends the failure of the previous one: the node is pending
// until it reports again.
func SetAgentServedConfig(database *sql.DB, driver, agentID, configName, checksum string) error {
	now := NowValue(driver)
	_, err := database.Exec(`UPDATE agents SET state = CASE WHEN LOWER(COALESCE(state, '')) = 'failure' AND LOWER(COALESCE(served_config_checksum, '')) <> LOWER(?) THEN 'pending_apply' ELSE state END,
		served_config_name = ?, served_config_checksum = ?, served_at = ? WHERE agent_id = ?`, checksum, nullIfEmpty(configName), nullIfEmpty(checksum), now, agentID)
	return err
}

// SetAgentAppliedConfig promotes a node's served configuration to the confirmed
// "applied" state (the node consumed the served version).
func SetAgentAppliedConfig(database *sql.DB, driver, agentID, configName, checksum string) error {
	now := NowValue(driver)
	_, err := database.Exec(`UPDATE agents SET applied_config_name = ?, applied_config_checksum = ?, applied_at = ? WHERE agent_id = ?`, nullIfEmpty(configName), nullIfEmpty(checksum), now, agentID)
	return err
}

// SetAgentAppliedConfigTx is SetAgentAppliedConfig scoped to an existing report
// transaction, so the applied promotion commits atomically with the report.
//
// It always records the reported checksum (whether or not rollout is enabled)
// and derives config_apply_state from the reported checksum versus the current
// target read inside the SAME transaction. reportedOK is whether the report's
// status was "success". A Success report for an older MOF therefore never moves
// a node away from pending (configApplyState returns pending when the reported
// checksum differs from the target).
func SetAgentAppliedConfigTx(tx *sql.Tx, driver, agentID, configName, checksum string, reportedOK bool) error {
	now := NowValue(driver)
	target := currentChecksumForConfigTx(tx, configName)
	state := configApplyState(checksum, target, reportedOK)
	_, err := tx.Exec(`UPDATE agents SET applied_config_name = ?, applied_config_checksum = ?, applied_at = ?, config_apply_state = ?, config_apply_checked_at = ? WHERE agent_id = ?`,
		nullIfEmpty(configName), nullIfEmpty(checksum), now, state, now, agentID)
	return err
}

// ---------------------------------------------------------------------------
// Dependencies (DAG)
// ---------------------------------------------------------------------------

// ListGroupDependencies returns the IDs of the groups a group depends on.
func ListGroupDependencies(database *sql.DB, groupID int64) ([]int64, error) {
	rows, err := database.Query(`SELECT depends_on_group_id FROM group_dependencies WHERE group_id = ? ORDER BY depends_on_group_id`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListGroupDependents returns the IDs of the groups that depend on a group.
func ListGroupDependents(database *sql.DB, groupID int64) ([]int64, error) {
	rows, err := database.Query(`SELECT group_id FROM group_dependencies WHERE depends_on_group_id = ? ORDER BY group_id`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// dependencyMu makes the cycle check and the insertion of an edge one step: two
// opposite edges added together would each pass the check.
var dependencyMu sync.Mutex

// AddGroupDependency inserts a dependency edge (group depends_on dep). It
// rejects a self-dependency and any change that would create a cycle.
func AddGroupDependency(database *sql.DB, groupID, dependsOn int64) error {
	if groupID == dependsOn {
		return fmt.Errorf("a group cannot depend on itself")
	}
	// R3 — only real deployment rings (positive group ids) may participate in a
	// dependency edge. The virtual groups (Orphaned id=0, Quarantine id=-1) are
	// serving buckets, not rollout rings, so they can be neither a dependent nor
	// a dependency.
	if groupID <= 0 || dependsOn <= 0 {
		return fmt.Errorf("dependencies are only allowed between real deployment rings (positive group ids); the virtual Orphaned/Quarantine groups cannot be a dependency")
	}
	dependencyMu.Lock()
	defer dependencyMu.Unlock()
	// Reject cycles before persisting.
	if err := ensureNoCycleFrom(database, groupID, dependsOn); err != nil {
		return err
	}
	_, err := database.Exec(`INSERT INTO group_dependencies (group_id, depends_on_group_id) VALUES (?, ?)`, groupID, dependsOn)
	return err
}

// RemoveGroupDependency deletes a dependency edge.
func RemoveGroupDependency(database *sql.DB, groupID, dependsOn int64) error {
	_, err := database.Exec(`DELETE FROM group_dependencies WHERE group_id = ? AND depends_on_group_id = ?`, groupID, dependsOn)
	return err
}

// ensureNoCycleFrom performs a DFS from the candidate dependency to detect
// whether adding edge groupID->dependsOn would create a cycle (i.e. dependsOn
// already reaches groupID via existing edges). An edge that cannot be read is an
// error: the cycle could go through it.
func ensureNoCycleFrom(database *sql.DB, groupID, dependsOn int64) error {
	seen := map[int64]bool{}
	var dfs func(int64) (bool, error)
	dfs = func(node int64) (bool, error) {
		if node == groupID {
			return true, nil
		}
		if seen[node] {
			return false, nil
		}
		seen[node] = true
		deps, err := ListGroupDependencies(database, node)
		if err != nil {
			return false, err
		}
		for _, d := range deps {
			if cycle, err := dfs(d); cycle || err != nil {
				return cycle, err
			}
		}
		return false, nil
	}
	cycle, err := dfs(dependsOn)
	if err != nil {
		return fmt.Errorf("check the dependencies: %w", err)
	}
	if cycle {
		return fmt.Errorf("adding this dependency would create a deployment-ring cycle")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Gate evaluation
// ---------------------------------------------------------------------------

// EvaluateGate computes the rollout decision for a single node. When the global
// "deploy by group" mode is off, the gate is always open (legacy behaviour).
// Orphaned nodes (no effective group) are the last ring: they open only once
// every other gated group is open.
func EvaluateGate(database *sql.DB, agentID string) (GateDecision, error) {
	enabled, err := rolloutEnabled(database)
	if err != nil {
		return gateErrorDecision("", "rollout master switch", err), nil
	}
	if !enabled {
		return GateDecision{Blocked: false, State: GateStateOpen}, nil
	}
	resolved, err := ResolveAgentGroup(database, agentID)
	if err != nil {
		return gateErrorDecision("", "resolve agent group", err), nil
	}
	if resolved == nil {
		return evaluateOrphanGate(database)
	}
	return evaluateGroupGate(database, resolved.ID, resolved.Name)
}

// PullGateDecision is the hot-path gate decision used by the GetDscAction pull.
// Unlike EvaluateGate (which recomputes the gate by loading every membership rule
// and computing per-member progress on each call), PullGateDecision is a READ: it
// reads the persisted gate decision (group_gate) that the rollout monitor already
// computes and persists, plus the cached membership (agents.effective_group_id).
// This keeps the per-pull database cost constant regardless of ring size or the
// number of dependencies, and removes the N+1 progress queries from the pull path.
//
// It fails CLOSED on any error or when no persisted decision exists (a safety gate
// must never release a version just because data is missing).
func PullGateDecision(database *sql.DB, agentID string) (GateDecision, error) {
	// Resolve the node's membership first. Quarantine (R3) is an always-on
	// membership/serving policy, not a rollout-gate policy: a quarantined node
	// (no tag) is never served a configuration, even when the rollout master
	// switch is off.
	resolved, quarantined, err := resolveAgentGroupCached(database, agentID)
	if err != nil {
		return gateErrorDecision("", "resolve agent group", err), nil
	}
	if quarantined {
		// R3 — a node with no tag is quarantined. We answer OK (the LCM stops
		// pulling) but never assign a new/updated configuration until an admin
		// adds a tag or forces the node into a ring (with a justification).
		return GateDecision{Blocked: true, State: GateStateClosed, GroupName: QuarantineGroupName,
			Reason: "node is quarantined (has no tag); no configuration is served until an admin tags it or forces it into a ring"}, nil
	}
	enabled, err := rolloutEnabled(database)
	if err != nil {
		return gateErrorDecision("", "rollout master switch", err), nil
	}
	if !enabled {
		return GateDecision{Blocked: false, State: GateStateOpen}, nil
	}
	if resolved == nil {
		return orphanDecision(database)
	}
	return ringDecision(database, resolved.ID, resolved.Name, agentID)
}

// RingDecision is the decision that a node of this ring gets now, for the console (#42).
// The stored state alone does not tell it: the monitor can be stopped, the gate disabled, or
// the deployment paused. The caller checks the master switch first: without it, no ring has
// a decision. The only difference for a node is the retry of a failed one (see ringDecision).
func RingDecision(database *sql.DB, group schema.Group) (GateDecision, error) {
	if group.Orphaned {
		return orphanDecision(database)
	}
	return ringDecision(database, group.ID, group.Name, "")
}

// orphanDecision is the decision of the nodes that have a tag but no ring.
func orphanDecision(database *sql.DB) (GateDecision, error) {
	// Global pause also holds back the orphan ring (there is no per-ring
	// force/freeze on orphans, so pause applies unconditionally).
	paused, perr := groupDeploymentPaused(database)
	if perr != nil {
		return gateErrorDecision("Orphaned", "rollout pause", perr), nil
	}
	if paused {
		return GateDecision{Blocked: true, State: GateStatePaused, GroupName: "Orphaned",
			Reason: "orphans wait while the deployment is globally paused"}, nil
	}
	return pullOrphanGate(database)
}

// ringDecision is the decision of a real ring. An empty agentID asks for the ring itself;
// with a node, a node that failed can retry in a ring that froze by itself.
func ringDecision(database *sql.DB, groupID int64, groupName, agentID string) (GateDecision, error) {
	policy, err := GetRolloutPolicy(database, groupID)
	if err != nil {
		return gateErrorDecision(groupName, "rollout policy", err), nil
	}
	// A ring whose gate is disabled runs open (legacy behaviour); it must not be
	// held back by a stale persisted gate state.
	if !policy.GateEnabled {
		return ungatedDecision(database, groupID, groupName)
	}
	dec, err := readPersistedGate(database, groupID, groupName)
	if err != nil {
		return dec, err
	}
	// A ring that froze by itself still lets its failed nodes try the version they
	// already received: they could never recover otherwise, and the ring with them.
	if agentID != "" && dec.State == GateStateFrozen && !dec.ManualFreeze {
		retry, rerr := failedOnCurrentVersion(database, agentID)
		if rerr != nil {
			return gateErrorDecision(groupName, "failed node", rerr), nil
		}
		if !retry {
			return dec, nil
		}
		dec = GateDecision{Blocked: false, State: GateStateOpen, GroupName: groupName}
	}
	// Global pause (B.2): a clean stop that suspends every ring without opening
	// the gate. Precedence is force > per-ring freeze > pause > gate state, so a
	// forced-open or manually frozen ring is NOT overridden by the pause (an
	// explicit admin action wins over the global pause).
	if !isBlockedGateState(dec.State) && dec.State != GateStateForcedOpen {
		paused, perr := groupDeploymentPaused(database)
		if perr != nil {
			return gateErrorDecision(groupName, "rollout pause", perr), nil
		}
		if paused {
			return GateDecision{Blocked: true, State: GateStatePaused, GroupName: groupName,
				Reason: fmt.Sprintf("group %q is globally paused", groupName)}, nil
		}
	}
	return dec, nil
}

// ungatedDecision is the decision of a ring whose gate is disabled. It has no condition
// to meet, but an administrator can still stop it: a manual freeze and the global pause
// apply to every ring (#38).
func ungatedDecision(database *sql.DB, groupID int64, groupName string) (GateDecision, error) {
	frozen, err := manuallyFrozen(database, groupID)
	if err != nil {
		return gateErrorDecision(groupName, "manual freeze", err), nil
	}
	if frozen {
		return frozenByAdministrator(groupName), nil
	}
	paused, err := groupDeploymentPaused(database)
	if err != nil {
		return gateErrorDecision(groupName, "rollout pause", err), nil
	}
	if paused {
		return GateDecision{Blocked: true, State: GateStatePaused, GroupName: groupName,
			Reason: fmt.Sprintf("group %q is globally paused", groupName)}, nil
	}
	return GateDecision{Blocked: false, State: GateStateOpen, GroupName: groupName}, nil
}

// manuallyFrozen reports whether an administrator froze the ring.
func manuallyFrozen(database *sql.DB, groupID int64) (bool, error) {
	var frozen int
	_, err := QueryOptional(database.QueryRow(`SELECT CASE WHEN COALESCE(frozen_manually, 0) <> 0 THEN 1 ELSE 0 END FROM group_gate WHERE group_id = ?`, groupID), &frozen)
	if isMissingTable(err) || isMissingColumn(err) {
		return false, nil
	}
	return frozen == 1, err
}

func frozenByAdministrator(groupName string) GateDecision {
	return GateDecision{Blocked: true, State: GateStateFrozen, GroupName: groupName, ManualFreeze: true,
		Reason: fmt.Sprintf("group %q is frozen by an administrator", groupName)}
}

// failedOnCurrentVersion reports whether a node failed on the current version of its
// configuration, which it therefore already received. It is the definition of a
// failed member in computeGroupProgressAggregated.
func failedOnCurrentVersion(database *sql.DB, agentID string) (bool, error) {
	var state, applied, served string
	err := database.QueryRow(`SELECT COALESCE(state, ''), COALESCE(applied_config_checksum, ''), COALESCE(served_config_checksum, '') FROM agents WHERE agent_id = ?`,
		agentID).Scan(&state, &applied, &served)
	if err != nil {
		return false, err
	}
	if !strings.EqualFold(state, "Failure") {
		return false, nil
	}
	current := currentChecksumForConfig(database, agentConfigName(database, agentID))
	return current != "" && (strings.EqualFold(applied, current) || strings.EqualFold(served, current)), nil
}

// revisionUnknown is returned by currentConfigRevision when the counter cannot be
// read. No decision may be released or stored with it.
const revisionUnknown int64 = -1

// currentConfigRevision returns the global configuration revision counter
// (dsc_settings.config_revision). It is bumped on every configuration publish,
// and the rollout monitor stamps each persisted gate decision with the revision
// it saw, so the pull path can reject a decision that predates a publish (R10)
// at O(1) cost, independent of ring size. A missing column / row (a legacy DB
// before the counter) yields 0; a read error yields revisionUnknown.
func currentConfigRevision(database *sql.DB) int64 {
	var rev int64
	if err := database.QueryRow(`SELECT config_revision FROM dsc_settings WHERE id = 1`).Scan(&rev); err != nil {
		if err == sql.ErrNoRows || isMissingTable(err) || isMissingColumn(err) {
			return 0
		}
		logs.Errorf("[ROLLOUT] read config_revision: %v", err)
		return revisionUnknown
	}
	return rev
}

// BumpConfigRevision increments the global configuration revision counter
// (dsc_settings.config_revision) and returns the new value. It is called on every
// configuration publish AND whenever a node's configuration binding changes
// (assign/unassign, enrollment, config delete, history cleanup), so the rollout
// gate pull path can detect (at O(1) cost) that a persisted gate decision
// predates the change (R10). When the row is missing it initializes the counter
// to 1. A missing table/column is a no-op (the counter stays 0).
func BumpConfigRevision(database *sql.DB) (int64, error) {
	tx, err := database.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rev, err := bumpConfigRevisionTx(tx)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

// BumpConfigRevisionWith runs fn inside a transaction and, when changed is true,
// bumps the global configuration revision atomically with the writes performed
// by fn (R10). Because the bump commits with the writes, a concurrent monitor
// can never record a gate decision computed on one side of a config-set change
// with the other — the same atomicity the publish paths get. The bump runs after
// fn's writes (the safe order: a monitor that reads the new revision also reads
// the new links). Passing changed=false commits fn's writes without bumping, so
// a re-registration that rewrites the same links does not spuriously invalidate
// already-open rings.
//
// fn must perform its writes on the transaction it receives, not on the database.
// If fn returns an error, the transaction (and the bump — if any) is rolled back,
// so a config-set change is never committed without an invalidating bump.
func BumpConfigRevisionWith(database *sql.DB, changed bool, fn func(tx *sql.Tx) error) error {
	tx, err := database.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if changed {
		if _, err := bumpConfigRevisionTx(tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// bumpConfigRevisionTx is BumpConfigRevision scoped to an existing transaction,
// so a configuration publication and its revision bump commit atomically.
func bumpConfigRevisionTx(tx *sql.Tx) (int64, error) {
	res, err := tx.Exec(`UPDATE dsc_settings SET config_revision = config_revision + 1 WHERE id = 1`)
	if err != nil {
		// No counter yet (a legacy or minimal DB without the dsc_settings table /
		// column): no-op. The counter stays 0, so no persisted decision is ever
		// rejected on revision grounds, and the next schema ensure adds it.
		if isMissingColumn(err) || isMissingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		// Settings row missing (defensive): initialize the counter to 1.
		if _, err := tx.Exec(`INSERT INTO dsc_settings (id, config_revision) VALUES (1, 1)`); err != nil {
			return 0, err
		}
		return 1, nil
	}
	var rev int64
	if err := tx.QueryRow(`SELECT config_revision FROM dsc_settings WHERE id = 1`).Scan(&rev); err != nil {
		return 0, err
	}
	return rev, nil
}

// rolloutGateStaleBound is how old a persisted gate decision may be before it is
// no longer trusted (fail closed). It is twice the configured monitor interval,
// clamped to a hard ceiling, so a stalled monitor (or a very long interval)
// cannot serve an indefinitely stale decision (R10). When the config is not yet
// loaded (e.g. unit tests, or before the app config is set) the default 1-minute
// interval is used, giving a 2-minute bound.
func rolloutGateStaleBound() time.Duration {
	intervalMin := 1
	if config.Current != nil && config.Current.DSCPullServer.RolloutMonitorIntervalMins > 0 {
		intervalMin = config.Current.DSCPullServer.RolloutMonitorIntervalMins
	}
	bound := time.Duration(intervalMin) * 2 * time.Minute
	const hardMax = 120 * time.Minute
	if bound > hardMax {
		bound = hardMax
	}
	if bound < 2*time.Minute {
		bound = 2 * time.Minute
	}
	return bound
}

// reasonOutdatedRevision is the freshness failure that a new evaluation settles.
const reasonOutdatedRevision = "persisted decision is for a different configuration version"

// persistedGateFreshness reports whether a persisted gate decision can still be
// trusted, with a human reason when it cannot (R10). A decision must not release
// a ring when it is stale (the monitor may be stuck, or a long interval) or when
// it was computed for a different configuration version than the current one (a
// new version was published but the monitor has not re-evaluated yet). Callers
// must fail closed (blocked) when it returns ok=false.
//
// The revision comparison only applies to a release decision (open/forced_open),
// where staleness would actually release a version; a closed/frozen/error
// decision is always safe to keep. The staleness bound always applies.
//
// currentRevision is the global configuration revision read once by the caller
// (currentConfigRevision) and configRevision is the revision stamped on the
// persisted decision. Comparing the two is O(1) — it never recomputes the ring's
// version per member, which is what keeps the pull path constant regardless of
// ring size (R10 perf regression fix).
func persistedGateFreshness(currentRevision int64, state string, configRevision int64, updatedAt string) (bool, string) {
	// Bounded staleness: a decision older than the bound is no longer trusted.
	if ts, ok := parseDBTimeString(updatedAt); !ok || time.Since(ts) > rolloutGateStaleBound() {
		return false, "persisted decision is stale (monitor may be delayed or stopped)"
	}
	// Revision freshness: for a release decision, the decision must have been
	// computed for the current configuration revision. A legacy row stamped 0
	// (before the counter) matches a counter that is still 0; a mismatch means a
	// publish happened and the monitor has not re-evaluated the ring yet.
	if !isBlockedGateState(state) && currentRevision == revisionUnknown {
		return false, "the configuration revision could not be read"
	}
	if !isBlockedGateState(state) && configRevision != currentRevision {
		return false, reasonOutdatedRevision
	}
	return true, ""
}

// isOutdatedRefusal reports whether a stored refusal was computed for another
// configuration revision. A frozen ring stays closed whatever the revision.
func isOutdatedRefusal(currentRevision int64, state string, configRevision int64) bool {
	return isBlockedGateState(state) && state != GateStateFrozen &&
		currentRevision != revisionUnknown && configRevision != currentRevision
}

// readPersistedGate returns the gate decision from the materialized group_gate
// row. It fails closed when the row is missing (the monitor has not persisted a
// decision yet) or on a read error.
func readPersistedGate(database *sql.DB, groupID int64, groupName string) (GateDecision, error) {
	var state, version, blockingReason, missingNodes, forcedVersion, forcedBy, forcedReason, forcedAt, updatedAt string
	var percent float64
	var applied, validated, total, frozenManually int
	var configRevision int64
	var blockingGroupID sql.NullInt64
	rev := currentConfigRevision(database)
	err := database.QueryRow(`SELECT group_id, state, COALESCE(version, ''), COALESCE(config_revision, 0), COALESCE([percent], 100),
		COALESCE(applied_members, 0), COALESCE(validated_members, 0), COALESCE(total_members, 0),
		blocking_group_id, COALESCE(blocking_reason, ''), COALESCE(missing_nodes, ''),
		COALESCE(forced_version, ''), COALESCE(forced_by, ''), COALESCE(forced_reason, ''),
		COALESCE(forced_at, ''), COALESCE(frozen_manually, 0), COALESCE(updated_at, '')
		FROM group_gate WHERE group_id = ?`, groupID).Scan(
		&groupID, &state, &version, &configRevision, &percent, &applied, &validated, &total,
		&blockingGroupID, &blockingReason, &missingNodes, &forcedVersion, &forcedBy,
		&forcedReason, &forcedAt, &frozenManually, &updatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			d := gateErrorDecision(groupName, "no persisted gate decision", err)
			d.Outdated = true // an evaluation creates it
			return d, nil
		}
		return gateErrorDecision(groupName, "read group gate", err), nil
	}
	// A persisted decision that is stale (older than the bound) or computed for a
	// different configuration revision must not release the ring (R10): fail closed
	// and let the monitor refresh it. The revision is compared at O(1) cost.
	if ok, reason := persistedGateFreshness(rev, state, configRevision, updatedAt); !ok {
		return GateDecision{Blocked: true, State: GateStateError, GroupName: groupName,
			Reason: fmt.Sprintf("group %q: %s", groupName, reason), Outdated: reason == reasonOutdatedRevision}, nil
	}
	return GateDecision{
		Blocked:   isBlockedGateState(state),
		State:     state,
		Reason:    blockingReason,
		GroupName: groupName,
		Percent:   percent,
		// An administrator's freeze applies to every node of the ring.
		ManualFreeze: frozenManually != 0,
		// A refusal computed before a configuration change is worth a new evaluation
		// too: the upstream ring may have validated since.
		Outdated: isOutdatedRefusal(rev, state, configRevision),
	}, nil
}

// pullOrphanGate opens the orphan ring only when every real (non-orphaned) gated
// group's persisted decision is open. It reads the materialized gate states (the
// monitor already computes them) instead of recomputing each ring's progress, so
// it stays a single read. A gated ring with no persisted decision is treated as
// blocking (fail closed).
func pullOrphanGate(database *sql.DB) (GateDecision, error) {
	rev := currentConfigRevision(database)
	rows, err := database.Query(`
		SELECT d.id, g.state, COALESCE(g.config_revision, 0), COALESCE(g.updated_at, '')
		FROM deployment_groups d
		LEFT JOIN group_rollout_policy p ON p.group_id = d.id
		LEFT JOIN group_gate g ON g.group_id = d.id
		WHERE p.group_id IS NULL OR p.gate_enabled = 1 OR COALESCE(g.frozen_manually, 0) <> 0`)
	if err != nil {
		return gateErrorDecision("Orphaned", "list group gates", err), nil
	}
	defer rows.Close()
	for rows.Next() {
		var groupID int64
		var state sql.NullString
		var configRevision int64
		var updatedAt string
		if err := rows.Scan(&groupID, &state, &configRevision, &updatedAt); err != nil {
			return gateErrorDecision("Orphaned", "read group gate", err), nil
		}
		// A gated ring with no persisted gate row (monitor not yet run) must not
		// be silently treated as open: that would release to the orphan ring.
		if !state.Valid || isBlockedGateState(state.String) {
			return GateDecision{Blocked: true, State: GateStateClosed, GroupName: "Orphaned",
				Reason: "orphans wait for a gated deployment ring", Outdated: !state.Valid || isOutdatedRefusal(rev, state.String, configRevision)}, nil
		}
		// A gated ring persisted open but stale / for a different revision must not
		// open the orphan ring (R10): fail closed.
		if ok, reason := persistedGateFreshness(rev, state.String, configRevision, updatedAt); !ok {
			return GateDecision{Blocked: true, State: GateStateClosed, GroupName: "Orphaned",
				Reason: fmt.Sprintf("orphans wait: gated ring id=%d %s", groupID, reason), Outdated: reason == reasonOutdatedRevision}, nil
		}
	}
	if err := rows.Err(); err != nil {
		return gateErrorDecision("Orphaned", "list group gates", err), nil
	}
	return GateDecision{Blocked: false, State: GateStateOpen, GroupName: "Orphaned"}, nil
}

// evaluateGroupGate computes the gate decision for a group.
// evaluateGroupGate evaluates the gate of a single ring. It is a thin wrapper
// over the memoized recursion (FN2/F3): gate dependencies are transitive, so a
// ring is open only when every upstream ring is also open (not merely satisfied
// at promotion_percent).
func evaluateGroupGate(database *sql.DB, groupID int64, groupName string) (GateDecision, error) {
	return evaluateGroupGateWithCache(database, groupID, groupName, nil)
}

func evaluateGroupGateWithCache(database *sql.DB, groupID int64, groupName string, cache *rolloutTickCache) (GateDecision, error) {
	driver := ""
	if config.Current != nil {
		driver = config.Current.Database.Driver
	}
	return evaluateGroupGateMemoWithCache(database, driver, groupID, groupName, map[int64]GateDecision{}, cache)
}

// evaluateGroupGateMemo evaluates a ring's gate, recursing on its dependencies
// and memoizing each result. Cycles are rejected on save; if the database holds one
// anyway, the ring that is met again is an error, so the recursion always ends and
// the rings of the cycle stay closed. The memo keeps the cost linear in the number
// of rings. The pull path reads the persisted decision, so the extra work
// is in the monitor only.
func evaluateGroupGateMemo(database *sql.DB, driver string, groupID int64, groupName string, memo map[int64]GateDecision) (GateDecision, error) {
	return evaluateGroupGateMemoWithCache(database, driver, groupID, groupName, memo, nil)
}

func evaluateGroupGateMemoWithCache(database *sql.DB, driver string, groupID int64, groupName string, memo map[int64]GateDecision, cache *rolloutTickCache) (GateDecision, error) {
	if d, ok := memo[groupID]; ok {
		return d, nil
	}
	memo[groupID] = GateDecision{Blocked: true, State: GateStateError, GroupName: groupName,
		Reason: fmt.Sprintf("group %q depends on itself through a dependency cycle: remove one of the dependencies", groupName)}
	d, err := evaluateGroupGateBodyWithCache(database, driver, groupID, groupName, memo, cache)
	if err == nil {
		memo[groupID] = d
	}
	return d, err
}

// evaluateGroupGateBody is the current gate body, decoupled from the wrapper so
// an upstream ring can be evaluated recursively. It reports the root cause in the
// reason string (e.g. `blocked by upstream "val": blocked by upstream "rec":
// blocked by "dev": 60 % validated`).
func evaluateGroupGateBody(database *sql.DB, driver string, groupID int64, groupName string, memo map[int64]GateDecision) (GateDecision, error) {
	return evaluateGroupGateBodyWithCache(database, driver, groupID, groupName, memo, nil)
}

func evaluateGroupGateBodyWithCache(database *sql.DB, driver string, groupID int64, groupName string, memo map[int64]GateDecision, cache *rolloutTickCache) (GateDecision, error) {
	policy, err := GetRolloutPolicy(database, groupID)
	if err != nil {
		return gateErrorDecision(groupName, "rollout policy", err), nil
	}
	cur, err := GetGroupGate(database, groupID)
	if err != nil {
		return gateErrorDecision(groupName, "group gate", err), nil
	}
	// A durable manual freeze (FreezeGroupGate) keeps the ring closed until an
	// admin unfreezes it. Distinct from the auto-freeze derived from a failure
	// ratio (recomputed on every evaluation), so a manual freeze is never
	// silently cleared by the monitor.
	if cur.FrozenManually {
		return frozenByAdministrator(groupName), nil
	}
	if !policy.GateEnabled {
		return GateDecision{Blocked: false, State: GateStateOpen, GroupName: groupName}, nil
	}
	// A version-scoped force keeps the gate open for the current version, and
	// also skips the observation soak (F10) so an administrator can expedite.
	if cur.State == GateStateForcedOpen && cur.ForcedVersion != "" {
		var holds bool
		if holds, cache, err = forceHolds(database, groupID, cur.ForcedVersion, cache); err != nil {
			return gateErrorDecision(groupName, "ring version", err), nil
		}
		if holds {
			return GateDecision{Blocked: false, State: GateStateForcedOpen, GroupName: groupName}, nil
		}
	}
	// Auto-freeze: this ring's own failure ratio exceeds the tolerance.
	progress, err := computeGroupProgress(database, groupID)
	if err != nil {
		return gateErrorDecision(groupName, "group progress", err), nil
	}
	if progress.Total > 0 && policy.FailureTolerancePct >= 0 {
		failedRatio := float64(progress.Failed) / float64(progress.Total) * 100
		if failedRatio > policy.FailureTolerancePct {
			return GateDecision{Blocked: true, State: GateStateFrozen, GroupName: groupName,
				Reason: fmt.Sprintf("group %q auto-frozen: %.0f%% of nodes failing (> %.0f%% tolerance)", groupName, failedRatio, policy.FailureTolerancePct)}, nil
		}
	}
	// Dependencies must be satisfied at promotion_percent AND not be blocked
	// themselves (transitive, FN2/F3).
	deps, err := ListGroupDependencies(database, groupID)
	if err != nil {
		return gateErrorDecision(groupName, "list dependencies", err), nil
	}
	for _, depID := range deps {
		depName := groupNameFor(database, depID)
		depProgress, err := computeGroupProgress(database, depID)
		if err != nil {
			return gateErrorDecision(groupName, "dependency "+depName+" progress", err), nil
		}
		if depProgress.Total == 0 {
			// An upstream ring with no active, ENROLLED member (all nodes in
			// maintenance / trash, all pre-enrolled, or no matching rule — e.g. a
			// name-pattern typo) must NOT be silently treated as satisfied: that
			// would release the version to the dependent ring. Close it (default)
			// unless the policy explicitly opts into treating an empty ring as
			// open. The reason distinguishes a genuinely empty/typo ring from one
			// that holds only pre-enrolled nodes.
			// A ring whose nodes have just registered is not empty: it stays blocking
			// until one of them reports.
			if policy.EmptyDependency == EmptyDependencyOpen && depProgress.AwaitingFirstReport == 0 {
				continue
			}
			clearObservation(database, groupID)
			return GateDecision{Blocked: true, State: GateStateClosed, GroupName: groupName, Reason: emptyDependencyReason(depName, depProgress)}, nil
		}
		percent := float64(depProgress.Validated) / float64(depProgress.Total) * 100
		if percent < policy.PromotionPercent {
			reason := fmt.Sprintf("blocked by %q: %.0f%% validated (%d/%d) < %.0f%%", depName, percent, depProgress.Validated, depProgress.Total, policy.PromotionPercent)
			if len(depProgress.Missing) > 0 {
				reason += "; awaiting: " + strings.Join(depProgress.Missing, ", ")
			}
			clearObservation(database, groupID)
			return GateDecision{Blocked: true, State: GateStateClosed, GroupName: groupName, Reason: reason, Percent: percent}, nil
		}
		// FN2/F3: the upstream ring's OWN gate must not be blocked/frozen.
		upstream, err := evaluateGroupGateMemoWithCache(database, driver, depID, depName, memo, cache)
		if err != nil {
			return gateErrorDecision(groupName, "upstream gate "+depName, err), nil
		}
		if upstream.Blocked {
			clearObservation(database, groupID)
			return GateDecision{Blocked: true, State: GateStateClosed, GroupName: groupName,
				Reason: fmt.Sprintf("blocked by upstream %q: %s", depName, upstream.Reason)}, nil
		}
	}
	// An approval also covers the observation window that came before it, so a node
	// that joins the ring does not start the window again.
	manual := policy.PromotionMode == "manual"
	if manual && cur.ApprovedVersion != "" {
		dec, settled, fresh := approvalDecision(database, cur, groupName, cache)
		if settled {
			return dec, nil
		}
		cache = fresh
	}
	// FN2/F10 — observation window: a ring with dependencies opens only once they
	// have continuously satisfied the threshold for observation_minutes. A ring
	// with no dependencies has nothing to observe.
	if policy.ObservationMinutes > 0 && len(deps) > 0 {
		if dec, waiting := observationDecision(database, driver, groupID, groupName, policy.ObservationMinutes); waiting {
			return dec, nil
		}
	}
	// Manual promotion mode: the gate stays closed until an admin approves the
	// current version. An approval is version-scoped (item 6): it opens the ring
	// only while it covers the ring (see readApproval) — a newer version resets it
	// and the ring returns to manual_wait. This branch is reached only after the
	// dependencies are satisfied and not frozen/paused, so an approval never
	// overrides an unmet dependency, a manual freeze or the global pause (F10).
	if manual {
		return withoutApprovalWithCache(database, groupID, groupName, cache), nil
	}
	return GateDecision{Blocked: false, State: GateStateOpen, GroupName: groupName}, nil
}

// forceHolds reports whether a forced version is still the version of the ring. The version
// can be published and forced after the snapshot of the pass: the snapshot is taken again
// before the force is said to be over, and returned for the rest of the evaluation.
func forceHolds(database *sql.DB, groupID int64, forced string, cache *rolloutTickCache) (bool, *rolloutTickCache, error) {
	version := currentGroupVersionWithCache(database, groupID, cache)
	if version != forced && cache != nil {
		fresh, err := cache.reload()
		if err != nil {
			return false, cache, err
		}
		cache = fresh
		version = currentGroupVersionWithCache(database, groupID, cache)
	}
	if version == "" {
		return false, cache, errRingVersion
	}
	return version == forced, cache, nil
}

// approvalDecision returns the decision of a ring that has a manual approval, and
// whether it settles the evaluation: it does not when the approval no longer holds.
func approvalDecision(database *sql.DB, cur GroupGate, groupName string, cache *rolloutTickCache) (GateDecision, bool, *rolloutTickCache) {
	approval, cache, err := readApprovalWithCache(database, cur.GroupID, cur.ApprovedVersion, cache)
	if err != nil {
		return gateErrorDecision(groupName, "approval", err), true, cache
	}
	return GateDecision{Blocked: false, State: GateStateOpen, GroupName: groupName, approval: approval}, approval.holds, cache
}

// observationDecision returns the refusal of a ring that is still in its
// observation window, and whether it applies.
func observationDecision(database *sql.DB, driver string, groupID int64, groupName string, minutes int) (GateDecision, bool) {
	version := currentGroupVersion(database, groupID)
	if version == "" {
		return gateErrorDecision(groupName, "ring version", errRingVersion), true
	}
	elapsed, err := observationElapsed(database, driver, groupID, version)
	if err != nil {
		return gateErrorDecision(groupName, "observation window", err), true
	}
	if elapsed >= time.Duration(minutes)*time.Minute {
		return GateDecision{}, false
	}
	return GateDecision{Blocked: true, State: GateStateClosed, GroupName: groupName,
		Reason: fmt.Sprintf("observing upstream rings: %d of %d min elapsed", int(elapsed.Minutes()), minutes)}, true
}

// emptyDependencyReason explains why an upstream ring with no counted member
// blocks: new nodes only, pre-enrolled nodes only, or nobody (a rule typo).
func emptyDependencyReason(name string, p GroupProgress) string {
	switch {
	case p.AwaitingFirstReport > 0:
		return fmt.Sprintf("blocked by group %q: no node has reported yet (%d awaiting first report)", name, p.AwaitingFirstReport)
	case p.NotEnrolled > 0:
		return fmt.Sprintf("blocked by empty group %q: no enrolled node (%d pre-enrolled)", name, p.NotEnrolled)
	}
	return fmt.Sprintf("blocked by empty group %q: no active member (empty_dependency=%s)", name, EmptyDependencyDefault)
}

// observationElapsed reports how long the dependencies of a ring have been
// continuously satisfied for the ring's current version. The first call after
// the dependencies become satisfied (or after the ring's version changes) starts
// the clock (FN2/F10).
func observationElapsed(database *sql.DB, driver string, groupID int64, version string) (time.Duration, error) {
	var since sql.NullString
	var sv sql.NullString
	err := database.QueryRow(`SELECT satisfied_since, satisfied_version FROM group_gate WHERE group_id = ?`, groupID).Scan(&since, &sv)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if since.Valid && sv.Valid && sv.String == version {
		if ts, ok := parseDBTimeString(since.String); ok {
			return time.Since(ts), nil
		}
	}
	// Start (or restart) the clock for this version. The MSSQL upsert uses the
	// MERGE form used elsewhere; SQLite uses ON CONFLICT (group_gate has
	// PRIMARY KEY (group_id)). The OPT3/F21 Dialect consolidation covers Now()
	// and Page(); the MERGE upsert remains an explicit per-site form because its
	// value placeholders differ between dialects.
	if IsMSSQL(driver) {
		_, err = database.Exec(`MERGE group_gate AS t
			USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
			WHEN MATCHED THEN UPDATE SET satisfied_since = ?, satisfied_version = ?
			WHEN NOT MATCHED THEN INSERT (group_id, state, satisfied_since, satisfied_version) VALUES (?, 'closed', ?, ?);`,
			groupID, NowValue(driver), version, groupID, NowValue(driver), version)
	} else {
		_, err = database.Exec(`INSERT INTO group_gate (group_id, state, satisfied_since, satisfied_version) VALUES (?, 'closed', ?, ?)
			ON CONFLICT(group_id) DO UPDATE SET satisfied_since = excluded.satisfied_since, satisfied_version = excluded.satisfied_version`,
			groupID, NowValue(driver), version)
	}
	if err != nil {
		return 0, err
	}
	return 0, nil
}

// clearObservation stops the observation clock when a dependency stops satisfying
// the threshold, so a flapping upstream ring cannot accumulate soak time (FN2/F10).
func clearObservation(database *sql.DB, groupID int64) {
	if _, err := database.Exec(`UPDATE group_gate SET satisfied_since = NULL, satisfied_version = NULL WHERE group_id = ?`, groupID); err != nil {
		logs.Errorf("[ROLLOUT] Error clearing the observation clock of group %d: %v", groupID, err)
	}
}

// evaluateOrphanGate opens the orphan ring only once every real gated group is
// open (orphaned nodes are served last).
func evaluateOrphanGate(database *sql.DB) (GateDecision, error) {
	groups, err := ListGroups(database)
	if err != nil {
		return gateErrorDecision("Orphaned", "list groups", err), nil
	}
	for _, g := range groups {
		if g.Orphaned {
			continue
		}
		// Quarantine (id=-1) is a membership/serving policy for untagged nodes,
		// not a deployment ring: it is never waited on by the orphan ring.
		if g.Quarantine {
			continue
		}
		policy, err := GetRolloutPolicy(database, g.ID)
		if err != nil {
			return gateErrorDecision("Orphaned", "rollout policy for group "+g.Name, err), nil
		}
		if !policy.GateEnabled {
			frozen, err := manuallyFrozen(database, g.ID)
			if err != nil {
				return gateErrorDecision("Orphaned", "manual freeze of group "+g.Name, err), nil
			}
			if !frozen {
				continue
			}
		}
		progress, err := computeGroupProgress(database, g.ID)
		if err != nil {
			return gateErrorDecision("Orphaned", "progress for group "+g.Name, err), nil
		}
		if progress.Total == 0 && progress.AwaitingFirstReport == 0 {
			continue
		}
		dec, _ := evaluateGroupGate(database, g.ID, g.Name)
		if dec.Blocked {
			state := GateStateClosed
			if dec.State == GateStateError {
				state = GateStateError
			}
			return GateDecision{Blocked: true, State: state, GroupName: "Orphaned",
				Reason: fmt.Sprintf("orphans wait for %q (%s)", g.Name, dec.Reason)}, nil
		}
	}
	return GateDecision{Blocked: false, State: GateStateOpen, GroupName: "Orphaned"}, nil
}

// currentGroupVersion returns a stable identifier for the current configuration
// snapshot of a group (the concatenation of each member's current checksum). It
// is used to scope a forced open or an approval to a specific release.
//
// Pre-enrolled members and members in maintenance are included, so a node that
// enrols or enters maintenance does not change the version (which would cancel an
// active approval or force and re-pin the deployment window). The entries are sorted so the version does not depend on
// the order in which the members are read. It is empty when the members cannot be
// read.
func currentGroupVersion(database *sql.DB, groupID int64) string {
	return currentGroupVersionWithCache(database, groupID, nil)
}

func currentGroupVersionWithCache(database *sql.DB, groupID int64, cache *rolloutTickCache) string {
	if cache != nil {
		version, _ := cache.ringSnapshot(groupID)
		return version
	}
	version, _, err := ringSnapshot(database, groupID)
	if err != nil {
		return ""
	}
	return version
}

// ringSnapshot returns the version of a ring (see currentGroupVersion) and, for each
// of its nodes, the configuration and checksum the version was made of (hashed).
func ringSnapshot(database *sql.DB, groupID int64) (string, map[string]string, error) {
	members, err := listRingMembers(database, groupID, true)
	if err != nil {
		return "", nil, err
	}
	digest := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return strings.ToUpper(hex.EncodeToString(h[:]))
	}
	var parts []string
	nodes := make(map[string]string, len(members))
	for _, m := range members {
		configName := agentConfigName(database, m.AgentID)
		checksum := currentChecksumForConfig(database, configName)
		parts = append(parts, configName+":"+checksum)
		nodes[m.AgentID] = ringMemberDigest(configName, checksum)
	}
	sort.Strings(parts)
	return digest(strings.Join(parts, "|")), nodes, nil
}

// ringApproval is a manual approval compared with the ring as it is now.
type ringApproval struct {
	holds   bool
	version string // current version of the ring
	members string // current nodes, as stored in group_gate.approved_members
	stored  string // approved nodes that were compared
	changed bool   // the stored approval must be moved to version and members
	system  bool   // given by the server, because there is nothing to deploy
}

// approvedBySystem and reasonNothingToDeploy are stored with an approval given by the
// server.
const approvedBySystem = "system"
const reasonNothingToDeploy = "nothing to deploy: every node already runs this version"

// withoutApproval is the decision of a ready manual ring that no approval covers: it
// waits for one, unless it has nothing to deploy.
func withoutApproval(database *sql.DB, groupID int64, groupName string) GateDecision {
	return withoutApprovalWithCache(database, groupID, groupName, nil)
}

func withoutApprovalWithCache(database *sql.DB, groupID int64, groupName string, cache *rolloutTickCache) GateDecision {
	approval, done, err := nothingToDeployWithCache(database, groupID, cache)
	if err != nil {
		return gateErrorDecision(groupName, "nodes of the ring", err)
	}
	if done {
		return GateDecision{Blocked: false, State: GateStateOpen, GroupName: groupName, Reason: reasonNothingToDeploy, approval: approval}
	}
	return GateDecision{Blocked: true, State: GateStateManualWait, GroupName: groupName,
		Reason: fmt.Sprintf("group %q requires manual promotion approval", groupName)}
}

// nothingToDeploy reports whether every node of a ring already runs the current version
// of its configuration, successfully. An approval would then release nothing, so nobody
// has to give it. A node in maintenance that is behind counts: it would get the version
// at its return. A node that never registered, or without a configuration, does not. A
// node that cannot be read is an error: the ring stays closed.
func nothingToDeploy(database *sql.DB, groupID int64) (ringApproval, bool, error) {
	return nothingToDeployWithCache(database, groupID, nil)
}

func nothingToDeployWithCache(database *sql.DB, groupID int64, cache *rolloutTickCache) (ringApproval, bool, error) {
	if cache != nil {
		// The snapshot is taken first: a publication in between makes the nodes late.
		version, nodes := cache.ringSnapshot(groupID)
		upToDate := 0
		for agentID := range nodes {
			a := cache.agents[agentID]
			if !agentEnrolled(a.state) {
				continue
			}
			current, err := cache.targetChecksum(agentID)
			if err != nil {
				return ringApproval{}, false, err
			}
			if current == "" {
				continue // no configuration
			}
			if a.hasErrorLastReport || !strings.EqualFold(a.appliedChecksum, current) ||
				strings.EqualFold(a.state, "Failure") || strings.EqualFold(a.state, "pending_reregistration") {
				return ringApproval{}, false, nil
			}
			upToDate++
		}
		a := ringApproval{holds: true, version: version, members: encodeApprovedMembers(nodes), changed: true, system: true}
		return a, upToDate > 0, nil
	}
	// The snapshot is taken first: a publication in between makes the nodes late.
	version, nodes, err := ringSnapshot(database, groupID)
	if err != nil {
		return ringApproval{}, false, err
	}
	upToDate := 0
	for agentID := range nodes {
		var state, applied string
		var hasError int
		err := database.QueryRow(`SELECT COALESCE(state, ''), COALESCE(applied_config_checksum, ''), CASE WHEN COALESCE(has_error_last_report, 0) = 1 THEN 1 ELSE 0 END FROM agents WHERE agent_id = ?`,
			agentID).Scan(&state, &applied, &hasError)
		if err != nil {
			return ringApproval{}, false, err
		}
		if !agentEnrolled(state) {
			continue
		}
		current, err := targetChecksum(database, agentID)
		if err != nil {
			return ringApproval{}, false, err
		}
		if current == "" {
			continue // no configuration
		}
		if hasError == 1 || !strings.EqualFold(applied, current) || strings.EqualFold(state, "Failure") || strings.EqualFold(state, "pending_reregistration") {
			return ringApproval{}, false, nil
		}
		upToDate++
	}
	a := ringApproval{holds: true, version: version, members: encodeApprovedMembers(nodes), changed: true, system: true}
	return a, upToDate > 0, nil
}

// targetChecksum returns the checksum of the MOF that a node must run, "" when it has no
// configuration. Unlike currentChecksumForConfig, it returns the read errors: the caller
// must not take a node that it cannot read for a node without a configuration (#55).
func targetChecksum(database *sql.DB, agentID string) (string, error) {
	cfgQuery := `SELECT configuration_name FROM agent_configurations WHERE agent_id = ? ORDER BY configuration_name LIMIT 1`
	if isMSSQL() {
		cfgQuery = `SELECT TOP 1 configuration_name FROM agent_configurations WHERE agent_id = ? ORDER BY configuration_name`
	}
	var name string
	if _, err := QueryOptional(database.QueryRow(cfgQuery, agentID), &name); err != nil {
		return "", fmt.Errorf("configuration of node %s: %w", agentID, err)
	}
	if name == "" { // same fallback as agentConfigName
		if _, err := QueryOptional(database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, agentID), &name); err != nil {
			return "", fmt.Errorf("name of node %s: %w", agentID, err)
		}
	}
	return configurationChecksum(database, name)
}

// configurationChecksum returns the checksum of the MOF of a configuration, "" when it
// does not exist. Unlike currentChecksumForConfig, it returns the read errors.
func configurationChecksum(database *sql.DB, name string) (string, error) {
	var checksum string
	found, err := QueryOptional(database.QueryRow(`SELECT COALESCE(mof_sha256, '') FROM configuration_model WHERE LOWER(name) = LOWER(?)`, name), &checksum)
	if err != nil {
		return "", fmt.Errorf("checksum of configuration %s: %w", name, err)
	}
	if found && checksum == "" {
		if checksum = repairMofSHA256(database, name); checksum == "" {
			return "", fmt.Errorf("checksum of configuration %s: the MOF could not be read", name)
		}
	}
	return checksum, nil
}

// readApproval tells whether an approval covers the ring as it is now. It does for
// the approved version. It also does when nodes joined or left since, as long as one
// approved node is still there and none of them got another configuration: nothing was
// published for the ring. saveGateEvaluation then moves the approval to the new set of
// nodes, so a later publication for a node that joined ends it as well.
func readApproval(database *sql.DB, groupID int64, approvedVersion string) (ringApproval, error) {
	return readSteadyApproval(database, groupID, approvedVersion, func() (string, map[string]string, error) {
		return ringSnapshot(database, groupID)
	})
}

// readApprovalWithCache is readApproval on the snapshot of a pass. The ring can change and
// be approved after the snapshot: when the approval and the snapshot differ, the snapshot is
// taken again, and returned for the rest of the evaluation.
func readApprovalWithCache(database *sql.DB, groupID int64, approvedVersion string, cache *rolloutTickCache) (ringApproval, *rolloutTickCache, error) {
	if cache == nil {
		a, err := readApproval(database, groupID, approvedVersion)
		return a, nil, err
	}
	stored, err := storedApprovedMembers(database, groupID)
	if err != nil {
		return ringApproval{}, cache, err
	}
	version, nodes := cache.ringSnapshot(groupID)
	a, err := compareApproval(stored, approvedVersion, version, nodes)
	if err != nil || !a.changed {
		return a, cache, err
	}
	fresh := cache
	a, err = readSteadyApproval(database, groupID, approvedVersion, func() (string, map[string]string, error) {
		c, err := cache.reload()
		if err != nil {
			return "", nil, err
		}
		fresh = c
		version, nodes := c.ringSnapshot(groupID)
		return version, nodes, nil
	})
	return a, fresh, err
}

// readSteadyApproval compares the stored approval with a snapshot of the ring. The two are
// not read together: when the approval follows a node in between (MoveApprovedMemberTx),
// they are read again.
func readSteadyApproval(database *sql.DB, groupID int64, approvedVersion string, snapshot func() (string, map[string]string, error)) (ringApproval, error) {
	stored, err := storedApprovedMembers(database, groupID)
	for attempt := 1; err == nil; attempt++ {
		var version, after string
		var nodes map[string]string
		if version, nodes, err = snapshot(); err != nil {
			break
		}
		if after, err = storedApprovedMembers(database, groupID); err != nil {
			break
		}
		if after == stored || attempt == gateRefreshAttempts {
			return compareApproval(stored, approvedVersion, version, nodes)
		}
		stored = after
	}
	return ringApproval{}, err
}

func storedApprovedMembers(database *sql.DB, groupID int64) (stored string, err error) {
	err = database.QueryRow(`SELECT COALESCE(approved_members, '') FROM group_gate WHERE group_id = ?`, groupID).Scan(&stored)
	return stored, err
}

// compareApproval compares the stored approval of a ring with its version and its nodes.
func compareApproval(stored, approvedVersion, version string, nodes map[string]string) (ringApproval, error) {
	members := encodeApprovedMembers(nodes)
	a := ringApproval{version: version, members: members, stored: stored, changed: version != approvedVersion || members != stored}
	if version == approvedVersion {
		a.holds = true
		return a, nil
	}
	if stored == "" {
		return a, nil // approved before the nodes were recorded
	}
	var approved map[string]string
	if err := json.Unmarshal([]byte(stored), &approved); err != nil {
		return ringApproval{}, fmt.Errorf("approved nodes: %w", err)
	}
	for id, config := range nodes {
		before, known := approved[id]
		if !known {
			continue
		}
		if before != config {
			a.holds = false
			return a, nil
		}
		a.holds = true
	}
	return a, nil
}

// encodeApprovedMembers is stable: the keys of a JSON object are sorted.
func encodeApprovedMembers(nodes map[string]string) string {
	b, _ := json.Marshal(nodes) // strings only: it cannot fail
	return string(b)
}

// ---------------------------------------------------------------------------
// Version-scoped deployment window (Partie B.1)
// ---------------------------------------------------------------------------

// windowMemberIDs returns the active, ENROLLED agent ids of a ring from the
// cached membership (agents.effective_group_id), used to pin the deployment
// window. It excludes deleted, maintenance and pre-enrolled nodes, matching the
// progress semantics: a pre-enrolled node that enrols during an open window is
// not pinned and therefore joins the NEXT version (spec, item 5).
func windowMemberIDs(database *sql.DB, groupID int64) ([]string, error) {
	rows, err := database.Query(`SELECT agent_id FROM agents WHERE effective_group_id = ? AND deleted_at IS NULL AND COALESCE(maintenance, 0) = 0 AND `+enrolledStateSQL, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// deploymentWindowActive reports whether a version-scoped deployment window is
// open for a ring, and the pinned version. A window is active when group_gate
// carries a deploying_version AND the snapshot has at least one member row.
func deploymentWindowActive(database *sql.DB, groupID int64) (string, bool, error) {
	var version string
	err := database.QueryRow(`SELECT COALESCE(deploying_version, '') FROM group_gate WHERE group_id = ?`, groupID).Scan(&version)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", false, nil
		}
		return "", false, err
	}
	if version == "" {
		return "", false, nil
	}
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM ring_deployment_members WHERE group_id = ? AND version = ?`, groupID, version).Scan(&n); err != nil {
		return "", false, err
	}
	return version, n > 0, nil
}

// snapshotDeploymentWindow pins the current active members of a ring for a given
// version into ring_deployment_members (replacing any prior window for the ring),
// and records the version on the group_gate row. It is called only when the ring
// starts deploying a new version, so its cost is per version change, not per tick.
func snapshotDeploymentWindow(database *sql.DB, driver string, groupID int64, version string) error {
	ids, err := windowMemberIDs(database, groupID)
	if err != nil {
		return err
	}
	if _, err := database.Exec(`DELETE FROM ring_deployment_members WHERE group_id = ?`, groupID); err != nil {
		return err
	}
	if len(ids) == 0 {
		// No active members: nothing to pin; clear the marker.
		_, err = database.Exec(`UPDATE group_gate SET deploying_version = NULL WHERE group_id = ?`, groupID)
		return err
	}
	// Insert the pinned members in batches: one statement per node makes a
	// version change cost O(nodes) round-trips, which is what hurts on SQL
	// Server at fleet scale (issue #15).
	const windowInsertBatch = 100
	for start := 0; start < len(ids); start += windowInsertBatch {
		end := start + windowInsertBatch
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		placeholders := make([]string, 0, len(chunk))
		args := make([]interface{}, 0, len(chunk)*3)
		for _, id := range chunk {
			placeholders = append(placeholders, "(?, ?, ?)")
			args = append(args, groupID, version, id)
		}
		if _, err := database.Exec(`INSERT INTO ring_deployment_members (group_id, version, agent_id) VALUES `+
			strings.Join(placeholders, ", "), args...); err != nil {
			return err
		}
	}
	// Upsert the deploying_version marker (the row may not exist yet on the first
	// tick of a version), without disturbing state/percent.
	if IsMSSQL(driver) {
		_, err = database.Exec(`MERGE group_gate AS t
USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
WHEN MATCHED THEN UPDATE SET deploying_version = ?
WHEN NOT MATCHED THEN INSERT (group_id, state, deploying_version) VALUES (?, 'closed', ?);`,
			groupID, version, groupID, version)
		return err
	}
	_, err = database.Exec(`INSERT INTO group_gate (group_id, state, deploying_version) VALUES (?, 'closed', ?)
ON CONFLICT(group_id) DO UPDATE SET deploying_version = excluded.deploying_version`, groupID, version)
	return err
}

// clearDeploymentWindow removes the pinned window for a ring and its marker.
func clearDeploymentWindow(database *sql.DB, driver string, groupID int64) error {
	if _, err := database.Exec(`DELETE FROM ring_deployment_members WHERE group_id = ?`, groupID); err != nil {
		return err
	}
	_, err := database.Exec(`UPDATE group_gate SET deploying_version = NULL WHERE group_id = ?`, groupID)
	return err
}

// reconcileDeploymentWindow opens a fresh version-scoped window when a ring starts
// deploying a version it is not currently pinning, and closes it when the
// deployment reaches its target (open / forced-open) or is frozen / abandoned.
// It keeps the monitor deterministic: the promotion denominator is stable for the
// whole roll, independent of membership changes.
func reconcileDeploymentWindow(database *sql.DB, driver string, groupID int64, currentVersion string, gate GroupGate) error {
	if currentVersion == "" {
		// No members / no configuration: nothing to pin.
		return clearDeploymentWindow(database, driver, groupID)
	}
	// A gate with no persisted row has not been evaluated yet (the very first
	// tick): it is in progress, so open a window rather than treat the default
	// open sentinel as "target reached".
	rowExists, err := groupGateRowExists(database, groupID)
	if err != nil {
		return err
	}
	if rowExists && (gate.State == GateStateOpen || gate.State == GateStateForcedOpen) {
		// This version reached its target (or was force-opened): close the window.
		return clearDeploymentWindow(database, driver, groupID)
	}
	if rowExists && gate.FrozenManually {
		// A manual freeze abandons the current roll: close the window.
		return clearDeploymentWindow(database, driver, groupID)
	}
	if gate.DeployingVersion != currentVersion {
		// A version change while the deployment is in progress (or the first tick
		// of a version): pin the current members for a stable denominator.
		return snapshotDeploymentWindow(database, driver, groupID, currentVersion)
	}
	return nil
}

// groupGateRowExists reports whether a group_gate row is persisted for a group.
func groupGateRowExists(database *sql.DB, groupID int64) (bool, error) {
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM group_gate WHERE group_id = ?`, groupID).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// ---------------------------------------------------------------------------
// Force / freeze (admin actions, audited + historized)
// ---------------------------------------------------------------------------

// checkReleaseScope verifies that a force or an approval covers one known version.
// The caller reads the revision BEFORE the version: a publication in between is
// detected here, and a later one leaves a row that the pull path rejects.
func checkReleaseScope(database *sql.DB, version string, revision int64) error {
	if version == "" || revision == revisionUnknown {
		return errRingVersion
	}
	if currentConfigRevision(database) != revision {
		return ErrGatePublishedMeanwhile
	}
	return nil
}

// ForceGroupGateOpen records an admin approval that opens a group's gate for the
// current version, with a mandatory reason. It is version-scoped: when the
// group moves to a newer version, the force no longer applies and the gate
// re-evaluates automatically.
func ForceGroupGateOpen(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("a justification is required to force the gate open")
	}
	revision := currentConfigRevision(database)
	version := currentGroupVersion(database, groupID)
	if err := checkReleaseScope(database, version, revision); err != nil {
		return err
	}
	now := NowValue(driver)
	if IsMSSQL(driver) {
		_, err := database.Exec(`MERGE group_gate AS t
USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
WHEN MATCHED THEN UPDATE SET state = ?, version = ?, config_revision = ?, forced_version = ?, forced_by = ?, forced_reason = ?, forced_at = ?, frozen_manually = 0, updated_at = ?
WHEN NOT MATCHED THEN INSERT (group_id, state, version, config_revision, forced_version, forced_by, forced_reason, forced_at, frozen_manually, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?);`,
			groupID, GateStateForcedOpen, version, revision, version, nullIfEmpty(actor), nullIfEmpty(reason), now, now,
			groupID, GateStateForcedOpen, version, revision, version, nullIfEmpty(actor), nullIfEmpty(reason), now, now)
		if err != nil {
			return err
		}
	} else {
		_, err := database.Exec(`INSERT INTO group_gate (group_id, state, version, config_revision, forced_version, forced_by, forced_reason, forced_at, frozen_manually, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
ON CONFLICT(group_id) DO UPDATE SET state = excluded.state, version = excluded.version, config_revision = excluded.config_revision, forced_version = excluded.forced_version, forced_by = excluded.forced_by, forced_reason = excluded.forced_reason, forced_at = excluded.forced_at, frozen_manually = 0, updated_at = ?`,
			groupID, GateStateForcedOpen, version, revision, version, nullIfEmpty(actor), nullIfEmpty(reason), now, now, now)
		if err != nil {
			return err
		}
	}
	_ = RecordGateEvent(database, driver, groupID, GateEventForceOpen, reason, actor, version, 100)
	_ = InsertAudit(database, driver, actor, "rollout.gate.force", "group",
		fmt.Sprintf("Forced gate open for group id=%d version=%s justify=%q", groupID, version, reason), "")
	return nil
}

// ApproveGroupGate approves a manual-promotion ring (promotion_mode=manual) for
// the current version, distinct from an emergency force. It only succeeds when a
// fresh evaluation returns manual_wait (dependencies satisfied, observation
// window elapsed, not frozen, gate enabled); otherwise it returns
// ErrGateNotManualWait so the API answers 409. During the global pause the approval is
// accepted: it releases nothing until the pause ends. The approval is version-scoped
// (a newer version resets it in evaluateGroupGateBody) and is recorded in the
// approved_* columns, never the forced_* columns.
func ApproveGroupGate(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	groupName := groupNameFor(database, groupID)
	revision := currentConfigRevision(database)
	dec, err := evaluateGroupGate(database, groupID, groupName)
	if err != nil {
		return err
	}
	if dec.State != GateStateManualWait {
		return fmt.Errorf("%w: ring %q is %s (%s)", ErrGateNotManualWait, groupName, dec.State, dec.Reason)
	}
	version, nodes, err := ringSnapshot(database, groupID)
	if err != nil {
		return errRingVersion
	}
	if len(nodes) == 0 {
		return fmt.Errorf("%w: add a node to %q first", ErrGateEmptyRing, groupName)
	}
	if err := checkReleaseScope(database, version, revision); err != nil {
		return err
	}
	members := encodeApprovedMembers(nodes)
	now := NowValue(driver)
	approvedAt := now
	if IsMSSQL(driver) {
		_, err := database.Exec(`MERGE group_gate AS t
USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
WHEN MATCHED THEN UPDATE SET state = ?, version = ?, config_revision = ?, approved_version = ?, approved_by = ?, approved_at = ?, approved_reason = ?, approved_members = ?, blocking_group_id = NULL, blocking_reason = NULL, missing_nodes = NULL, [percent] = 100, updated_at = ?
WHEN NOT MATCHED THEN INSERT (group_id, state, version, config_revision, approved_version, approved_by, approved_at, approved_reason, approved_members, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
			groupID, GateStateOpen, version, revision, version, nullIfEmpty(actor), approvedAt, nullIfEmpty(reason), members, now,
			groupID, GateStateOpen, version, revision, version, nullIfEmpty(actor), approvedAt, nullIfEmpty(reason), members, now)
		if err != nil {
			return err
		}
	} else {
		_, err := database.Exec(`INSERT INTO group_gate (group_id, state, version, config_revision, approved_version, approved_by, approved_at, approved_reason, approved_members, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(group_id) DO UPDATE SET state = excluded.state, version = excluded.version, config_revision = excluded.config_revision, approved_version = excluded.approved_version, approved_by = excluded.approved_by, approved_at = excluded.approved_at, approved_reason = excluded.approved_reason, approved_members = excluded.approved_members, blocking_group_id = NULL, blocking_reason = NULL, missing_nodes = NULL, [percent] = 100, updated_at = ?`,
			groupID, GateStateOpen, version, revision, version, nullIfEmpty(actor), approvedAt, nullIfEmpty(reason), members, now, now)
		if err != nil {
			return err
		}
	}
	_ = RecordGateEvent(database, driver, groupID, GateEventManualOpen, reason, actor, version, 100)
	memberCount := 0
	if prog, perr := computeGroupProgress(database, groupID); perr == nil {
		memberCount = prog.Total
	}
	_ = InsertAudit(database, driver, actor, "rollout.gate.approve", "group",
		fmt.Sprintf("Approved manual promotion for group id=%d version=%s reason=%q; %d node(s) will receive it", groupID, version, reason, memberCount), "")
	return nil
}

// UndoApprovalGroupGate recalls a manual promotion approval (item 6). It is only
// allowed while the approval is active for the ring's current version AND no node
// of the ring has been served that version since the approval (served_at >=
// approved_at with a served checksum matching the current target). If at least
// one node already received it, it returns *ApprovalServedError with the count,
// so the API answers 409 (the version cannot be recalled; use Freeze to stop
// further nodes). Otherwise it clears the approval and returns the ring to
// manual_wait (or whatever a fresh evaluation now says), stamping the current
// config revision so the pull path refuses the ring immediately (R10).
func UndoApprovalGroupGate(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	cur, err := GetGroupGate(database, groupID)
	if err != nil {
		return err
	}
	if cur.ApprovedVersion == "" {
		return ErrGateNoActiveApproval
	}
	approval, err := readApproval(database, groupID, cur.ApprovedVersion)
	if err != nil {
		return err
	}
	if !approval.holds {
		return ErrGateNoActiveApproval
	}
	// Nothing can be recalled from nodes that already run the version, and the ring would
	// open again at the next evaluation.
	if _, done, err := nothingToDeploy(database, groupID); err != nil {
		return err
	} else if done {
		return fmt.Errorf("%w: every node already runs this version, freeze the ring to hold it", ErrGateNoActiveApproval)
	}
	version := approval.version
	count, err := servedMembersSinceApproval(database, driver, groupID, cur.ApprovedAt, version)
	if err != nil {
		return err
	}
	if count > 0 {
		return &ApprovalServedError{Count: count}
	}
	// Clear the approval and re-evaluate so the ring returns to manual_wait (or
	// to its blocked state if the conditions no longer hold). The monitor will
	// persist the same decision; stamping the current revision here invalidates
	// any stale "open" decision on the pull path immediately.
	now := NowValue(driver)
	revision := currentConfigRevision(database)
	if IsMSSQL(driver) {
		_, err = database.Exec(`MERGE group_gate AS t
USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
WHEN MATCHED THEN UPDATE SET approved_version = NULL, approved_by = NULL, approved_at = NULL, approved_reason = NULL, approved_members = NULL, config_revision = ?, state = ?, version = ?, updated_at = ?;`,
			groupID, revision, GateStateManualWait, version, now)
		if err != nil {
			return err
		}
	} else {
		_, err = database.Exec(`UPDATE group_gate SET approved_version = NULL, approved_by = NULL, approved_at = NULL, approved_reason = NULL, approved_members = NULL, config_revision = ?, state = ?, version = ?, updated_at = ? WHERE group_id = ?`,
			revision, GateStateManualWait, version, now, groupID)
		if err != nil {
			return err
		}
	}
	_ = RecordGateEvent(database, driver, groupID, GateEventApprovalRevoked, reason, actor, version, 0)
	_ = InsertAudit(database, driver, actor, "rollout.gate.unapprove", "group",
		fmt.Sprintf("Recalled manual promotion approval for group id=%d version=%s reason=%q", groupID, version, reason), "")
	return nil
}

// servedMembersSinceApproval counts the members of a ring that have been served
// the current version since the approval. A node is considered served when its
// served_config_checksum is set and equals the current target checksum of its
// configuration, and its served_at is at or after the approval timestamp. This
// is what makes the version non-recallable once any node has received it.
func servedMembersSinceApproval(database *sql.DB, driver string, groupID int64, approvedAt, version string) (int, error) {
	if strings.TrimSpace(approvedAt) == "" {
		// No approval timestamp recorded (e.g. a forced row): fall back to this
		// ring's membership so the check stays safe (any served node blocks undo).
		approvedAt = "0001-01-01T00:00:00"
	}
	type member struct {
		agentID, configName, servedChecksum, servedAt string
	}
	// served_at is TEXT text on SQLite but DATETIME2 on SQL Server, so the select
	// must project it to a uniform "YYYY-MM-DD HH:MM:SS" string on both engines:
	// COALESCE(..., '') on a DATETIME2 column is a type error, and scanning a
	// time.Time into a string is rejected by database/sql.
	servedAtExpr := `COALESCE(a.served_at, '')`
	if IsMSSQL(driver) {
		servedAtExpr = `COALESCE(CONVERT(NVARCHAR(19), a.served_at, 120), '')`
	}
	rows, err := database.Query(`
		SELECT a.agent_id, COALESCE(ac.configuration_name, ''), COALESCE(a.served_config_checksum, ''), `+servedAtExpr+`
		FROM agents a
		LEFT JOIN agent_configurations ac ON ac.agent_id = a.agent_id
			AND ac.configuration_name = (SELECT MIN(ac2.configuration_name) FROM agent_configurations ac2 WHERE ac2.agent_id = a.agent_id)
		WHERE a.effective_group_id = ? AND a.deleted_at IS NULL AND COALESCE(a.maintenance, 0) = 0`, groupID)
	if err != nil {
		return 0, err
	}
	// Collect the rows first and close the cursor before running the nested
	// currentChecksumForConfig query below, so a single-connection pool never
	// deadlocks (same registry as computeGroupProgressAggregated).
	var members []member
	for rows.Next() {
		var m member
		if err := rows.Scan(&m.agentID, &m.configName, &m.servedChecksum, &m.servedAt); err != nil {
			rows.Close()
			return 0, err
		}
		members = append(members, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	count := 0
	for _, m := range members {
		configName := m.configName
		if strings.TrimSpace(configName) == "" {
			// Same fallback as everywhere else: the node name, not the agent id.
			configName = agentConfigName(database, m.agentID)
		}
		target := currentChecksumForConfig(database, configName)
		if target == "" || m.servedChecksum == "" || !strings.EqualFold(m.servedChecksum, target) {
			continue
		}
		servedTs, ok := parseDBTimeString(m.servedAt)
		if !ok {
			// No served_at timestamp (legacy): treat as served (safe side).
			count++
			continue
		}
		approvedTs, ok := parseDBTimeString(approvedAt)
		if !ok {
			approvedTs = time.Time{}
		}
		if !servedTs.Before(approvedTs) {
			count++
		}
	}
	return count, nil
}

// FreezeGroupGate freezes a group's gate: its nodes stop receiving the config
// (rollback / stop) until unfrozen by an admin.
func FreezeGroupGate(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("a justification is required to freeze the gate")
	}
	now := NowValue(driver)
	if IsMSSQL(driver) {
		_, err := database.Exec(`MERGE group_gate AS t
USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
WHEN MATCHED THEN UPDATE SET state = ?, frozen_manually = 1, updated_at = ?
WHEN NOT MATCHED THEN INSERT (group_id, state, frozen_manually, updated_at) VALUES (?, ?, 1, ?);`,
			groupID, GateStateFrozen, now, groupID, GateStateFrozen, now)
		if err != nil {
			return err
		}
	} else {
		_, err := database.Exec(`INSERT INTO group_gate (group_id, state, frozen_manually, updated_at) VALUES (?, ?, 1, ?)
ON CONFLICT(group_id) DO UPDATE SET state = ?, frozen_manually = 1, updated_at = ?`,
			groupID, GateStateFrozen, now, GateStateFrozen, now)
		if err != nil {
			return err
		}
	}
	_ = RecordGateEvent(database, driver, groupID, GateEventFreeze, reason, actor, "", 0)
	_ = InsertAudit(database, driver, actor, "rollout.gate.manual_freeze", "group",
		fmt.Sprintf("Froze gate for group id=%d justify=%q", groupID, reason), "")
	return nil
}

// UnfreezeGroupGate clears a manual freeze and stores the state the gate has
// without it. The ring only opens when its conditions are met.
func UnfreezeGroupGate(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	now := NowValue(driver)
	if IsMSSQL(driver) {
		_, err := database.Exec(`MERGE group_gate AS t
USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
WHEN MATCHED THEN UPDATE SET state = ?, forced_version = NULL, forced_by = NULL, forced_reason = NULL, forced_at = NULL, frozen_manually = 0, updated_at = ?
WHEN NOT MATCHED THEN INSERT (group_id, state, updated_at) VALUES (?, ?, ?);`,
			groupID, GateStateClosed, now, groupID, GateStateClosed, now)
		if err != nil {
			return err
		}
	} else {
		_, err := database.Exec(`INSERT INTO group_gate (group_id, state, updated_at) VALUES (?, ?, ?)
ON CONFLICT(group_id) DO UPDATE SET state = ?, forced_version = NULL, forced_by = NULL, forced_reason = NULL, forced_at = NULL, frozen_manually = 0, updated_at = ?`,
			groupID, GateStateClosed, now, GateStateClosed, now)
		if err != nil {
			return err
		}
	}
	_ = RecordGateEvent(database, driver, groupID, GateEventUnfreeze, reason, actor, "", 0)
	_ = InsertAudit(database, driver, actor, "rollout.gate.unfreeze", "group",
		fmt.Sprintf("Unfroze gate for group id=%d justify=%q", groupID, reason), "")
	// The revision is read before the evaluation: a publication in between leaves
	// a decision that the pull path rejects.
	revision := currentConfigRevision(database)
	_, err := ensureGroupGateRefreshed(database, driver, groupID, groupNameFor(database, groupID), currentGroupVersion(database, groupID), revision)
	return err
}

// RecordGateEvent appends a gate event to the append-only history.
func RecordGateEvent(database *sql.DB, driver string, groupID int64, action, reason, actor, version string, percent float64) error {
	now := NowValue(driver)
	_, err := database.Exec(`INSERT INTO group_gate_events (group_id, action, reason, actor, version, [percent], created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		groupID, action, nullIfEmpty(reason), nullIfEmpty(actor), nullIfEmpty(version), percent, now)
	return err
}

// ListGroupGateEvents returns the gate history for a group, newest first.
func ListGroupGateEvents(database *sql.DB, groupID int64, limit int) ([]GateEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	base := `SELECT id, group_id, action, COALESCE(reason, ''), COALESCE(actor, ''), COALESCE(version, ''), COALESCE([percent], 0), COALESCE(created_at, '') FROM group_gate_events WHERE group_id = ?`
	var rows *sql.Rows
	var err error
	if isMSSQL() {
		// SQL Server has no LIMIT: OFFSET/FETCH requires an ORDER BY (present).
		rows, err = database.Query(base+" ORDER BY id DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY", groupID, 0, limit)
	} else {
		rows, err = database.Query(base+" ORDER BY id DESC LIMIT ?", groupID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GateEvent
	for rows.Next() {
		var e GateEvent
		if err := rows.Scan(&e.ID, &e.GroupID, &e.Action, &e.Reason, &e.Actor, &e.Version, &e.Percent, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// gateRefreshAttempts bounds the evaluations of ensureGroupGateRefreshed when an
// administrator acts on the gate at the same time.
const gateRefreshAttempts = 3

// ensureGroupGateRefreshed recomputes and persists a group's gate state. It is
// used by the rollout monitor to drive promotion and alerts without a node pull.
// The version argument is the configuration version the decision was computed
// for (currentGroupVersion for that ring); it is persisted so the forced-open
// path can scope a force to a specific release. The revision argument is the
// current global configuration revision (currentConfigRevision), persisted so the
// pull path can reject a decision that predates a published version (R10) at
// O(1) cost.
//
// The decision is stored only if no administrator froze, forced, approved or
// released the ring since the gate was read. Otherwise the ring is evaluated
// again, so an action taken during a pass is never overwritten.
func ensureGroupGateRefreshed(database *sql.DB, driver string, groupID int64, groupName, version string, revision int64) (GateDecision, error) {
	return ensureGroupGateRefreshedWithCache(database, driver, groupID, groupName, version, revision, nil)
}

func ensureGroupGateRefreshedWithCache(database *sql.DB, driver string, groupID int64, groupName, version string, revision int64, cache *rolloutTickCache) (GateDecision, error) {
	var dec GateDecision
	for attempt := 0; attempt < gateRefreshAttempts; attempt++ {
		if attempt > 0 { // an administrator acted during the evaluation: read the fleet again
			fresh, err := cache.reload()
			if err != nil {
				return gateErrorDecision(groupName, "nodes of the ring", err), err
			}
			cache = fresh
		}
		seen, err := GetGroupGate(database, groupID)
		if err != nil {
			return gateErrorDecision(groupName, "group gate", err), err
		}
		dec, err = evaluateGroupGateWithCache(database, groupID, groupName, cache)
		if err != nil {
			return dec, err
		}
		saved, err := saveGateEvaluation(database, driver, seen, dec, version, revision)
		if err != nil {
			return dec, err
		}
		if saved {
			return dec, nil
		}
	}
	// The administrator's row stays in place; the next pass evaluates it.
	logs.Warnf("[ROLLOUT] gate of group %q (id=%d) kept changing during its evaluation, left to the next pass", groupName, groupID)
	return dec, nil
}

// saveGateEvaluation stores a decision computed from the gate row seen. It only
// writes the columns that the evaluation owns: the freeze, the force and the
// deployment window belong to other writers. It returns false, without writing,
// when the row is no longer in the state that was evaluated.
func saveGateEvaluation(database *sql.DB, driver string, seen GroupGate, dec GateDecision, version string, revision int64) (bool, error) {
	groupID := seen.GroupID
	if dec.State == GateStateError && seen.State == GateStateForcedOpen {
		// A pass that failed says nothing about the force: writing "error" would end
		// it for good. The row still carries its revision, so it releases no other
		// version, and it goes stale if the errors last.
		return true, nil
	}
	if dec.State != GateStateError && dec.ManualFreeze != seen.FrozenManually {
		// The freeze changed between the read of the row and the evaluation. The guard
		// below cannot see it when the row is back to what it was.
		return false, nil
	}
	exists, err := groupGateRowExists(database, groupID)
	if err != nil {
		return false, err
	}
	if !exists {
		// First evaluation. The row is born closed, never open. Losing the race to
		// another writer is not an error: the guarded update below then decides.
		if _, err := database.Exec(`INSERT INTO group_gate (group_id, state) SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM group_gate WHERE group_id = ?)`, groupID, GateStateClosed, groupID); err != nil {
			return false, err
		}
		seen.State = GateStateClosed
	}

	set := `state = ?, version = ?, config_revision = ?, updated_at = ?`
	args := []interface{}{dec.State, nullIfEmpty(version), revision, NowValue(driver)}
	// The live member counters make the materialized row, any export and the ring
	// detail page read the same numbers as the ring list.
	if progress, perr := computeGroupProgress(database, groupID); perr == nil {
		set += `, applied_members = ?, validated_members = ?, total_members = ?`
		args = append(args, progress.Applied, progress.Validated, progress.Total)
	} else {
		logs.Warnf("[ROLLOUT] refresh group %d member counters: %v", groupID, perr)
	}
	if dec.State == GateStateOpen || dec.State == GateStateForcedOpen {
		set += `, [percent] = 100, blocking_reason = '', blocking_group_id = NULL, missing_nodes = ''`
	} else {
		set += `, [percent] = ?, blocking_reason = ?`
		args = append(args, dec.Percent, dec.Reason)
	}
	// A ring whose dependencies are no longer satisfied loses its approval: it
	// must be approved again once they recover. A freeze, the global pause or an
	// evaluation error does not revoke it.
	revoked := ""
	if dec.State == GateStateClosed && seen.ApprovedVersion != "" {
		if seen.ApprovedBy != approvedBySystem { // nobody has to approve that one again
			revoked = seen.ApprovedVersion
		}
		set += `, approved_version = NULL, approved_by = NULL, approved_at = NULL, approved_reason = NULL, approved_members = NULL`
	}
	if dec.approval.changed {
		set += `, approved_version = ?, approved_members = ?`
		args = append(args, dec.approval.version, dec.approval.members)
	}
	if dec.approval.system {
		set += `, approved_by = ?, approved_at = ?, approved_reason = ?`
		args = append(args, approvedBySystem, NowValue(driver), reasonNothingToDeploy)
	}
	frozen := 0
	if seen.FrozenManually {
		frozen = 1
	}
	args = append(args, groupID, seen.State, frozen, seen.ForcedVersion, seen.ApprovedVersion)
	guard := ` WHERE group_id = ? AND state = ? AND COALESCE(frozen_manually, 0) = ? AND COALESCE(forced_version, '') = ? AND COALESCE(approved_version, '') = ?`
	if dec.approval.changed && !dec.approval.system {
		// The approval can also follow a node (MoveApprovedMemberTx) in the meantime.
		guard += ` AND COALESCE(approved_members, '') = ?`
		args = append(args, dec.approval.stored)
	}
	res, err := database.Exec(`UPDATE group_gate SET `+set+guard, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	recordGateTransition(database, driver, seen, dec, version)
	if revoked != "" {
		reason := "approval revoked: " + dec.Reason
		_ = RecordGateEvent(database, driver, groupID, GateEventApprovalRevoked, reason, "system", revoked, dec.Percent)
		_ = InsertAudit(database, driver, "system", "rollout.gate.unapprove", "group",
			fmt.Sprintf("Manual promotion approval revoked for group id=%d version=%s: %s", groupID, revoked, dec.Reason), "")
	}
	return true, nil
}

// recordGateTransition adds the openings, closings and automatic freezes decided by
// an evaluation to the history. The actions of an administrator write their own
// entry. A ring that waits for an approval, or whose evaluation failed, is closed
// for its nodes, so moving between those states is not a transition.
func recordGateTransition(database *sql.DB, driver string, seen GroupGate, dec GateDecision, version string) {
	held := func(state string) bool { return isBlockedGateState(state) && state != GateStateFrozen }
	action := ""
	switch {
	case dec.State == GateStateFrozen:
		if seen.State != GateStateFrozen && !seen.FrozenManually {
			action = GateEventAutoFrozen
		}
	case held(dec.State):
		if !held(seen.State) {
			action = GateEventClosed
		}
	case isBlockedGateState(seen.State):
		action = GateEventOpen
	}
	if action == "" {
		return
	}
	percent := dec.Percent
	if action == GateEventOpen {
		percent = 100
	}
	if err := RecordGateEvent(database, driver, seen.GroupID, action, dec.Reason, "system", version, percent); err != nil {
		logs.Errorf("[ROLLOUT] record %s of group %d: %v", action, seen.GroupID, err)
	}
}

// isBlockedGateState reports whether a gate decision state keeps the ring closed
// (so nodes are frozen) as opposed to open / forced-open.
func isBlockedGateState(state string) bool {
	switch state {
	case GateStateClosed, GateStateFrozen, GateStateManualWait, GateStateError, GateStatePaused:
		return true
	}
	return false
}

// RolloutMetrics is the aggregated progressive-rollout state exposed to /metrics
// (no node names; rings identified by numeric id).
type RolloutMetrics struct {
	Enabled        bool
	TotalGroups    int
	GatesByState   map[string]int
	NodesTotal     int
	NodesValidated int
}

// GatherRolloutMetrics aggregates the gate state across all real (non-orphaned)
// deployment rings. When the rollout tables do not exist yet (a database that
// predates the feature, or a degraded store) it reports an empty set without
// marking the database as down: the /metrics db_up gauge must reflect a real
// connectivity problem, not a missing optional feature schema.
func GatherRolloutMetrics(database *sql.DB) (RolloutMetrics, error) {
	m := RolloutMetrics{GatesByState: map[string]int{}}
	enabled, err := rolloutEnabled(database)
	if err != nil {
		if isMissingTable(err) || isMissingColumn(err) {
			return m, nil
		}
		return m, err
	}
	m.Enabled = enabled
	groups, err := ListGroups(database)
	if err != nil {
		if isMissingTable(err) {
			return m, nil
		}
		return m, err
	}
	for _, g := range groups {
		if g.Orphaned {
			continue
		}
		// Quarantine (id=-1) is a membership/serving policy for untagged nodes,
		// not a deployment ring: it must not count as a rollout group.
		if g.Quarantine {
			continue
		}
		m.TotalGroups++
		gate, _ := GetGroupGate(database, g.ID)
		m.GatesByState[gate.State]++
		progress, err := computeGroupProgress(database, g.ID)
		if err != nil {
			if isMissingTable(err) {
				continue
			}
			return m, err
		}
		m.NodesTotal += progress.Total
		m.NodesValidated += progress.Validated
	}
	return m, nil
}

// RunRolloutMonitor recomputes every real (non-orphaned) deployment ring's gate
// state, persists it (so the API / tracking screen reflect the live state) and
// raises a reviewable tray alert when a ring becomes blocked (dependency/manual
// wait) or auto-frozen (its own failure ratio exceeded the tolerance). Alerts
// are deduplicated on the gate state transition: a ring that stays blocked
// across ticks does not re-alert on every tick (the security-notification
// bumping still coalesces same-fingerprint open notifications).
// membershipRefreshBatch bounds how many agents the monitor re-resolves per tick,
// so the cached membership (agents.effective_group_id) stays fresh without the
// monitor blocking on a large fleet. The actual value is read from the database
// (dsc_settings.rollout_membership_refresh_batch); this constant is the built-in
// default and the load-test fallback.
const membershipRefreshBatch = defaultMembershipRefreshBatch

// forcedRing identifies a ring whose force was kept while its evaluation failed.
type forcedRing struct {
	database *sql.DB
	groupID  int64
}

// failingForces holds the rings already reported. Their row keeps "forced_open" (see
// saveGateEvaluation), so the stored state cannot show that the alert was raised.
// It is guarded by rolloutPassMu.
var failingForces = map[forcedRing]bool{}

// failureAlreadyReported reports whether a decision repeats an evaluation error that
// was already raised for a forced ring. Any other decision ends the episode.
func failureAlreadyReported(database *sql.DB, prev GroupGate, dec GateDecision, groupID int64) bool {
	key := forcedRing{database, groupID}
	if prev.State != GateStateForcedOpen || dec.State != GateStateError {
		delete(failingForces, key)
		return false
	}
	reported := failingForces[key]
	failingForces[key] = true
	return reported
}

func RunRolloutMonitor(database *sql.DB, driver string) (string, error) {
	// One pass at a time: a pass can also be requested between two ticks.
	rolloutPassMu.Lock()
	defer rolloutPassMu.Unlock()
	enabled, err := rolloutEnabled(database)
	if err != nil {
		return "", err
	}
	if !enabled {
		return "Rollout monitor: global deploy-by-group switch is off, skipping", nil
	}
	// The global configuration revision is read once per tick (O(1)) and stamped
	// on every ring's persisted decision, so a later publish invalidates them all
	// (R10) at O(1) cost on the pull path. It is read BEFORE the fleet: a change made
	// in between makes the decisions of this pass outdated, never wrongly current.
	revision := currentConfigRevision(database)
	if revision == revisionUnknown {
		return "", errors.New("the configuration revision could not be read")
	}
	// Resolve membership and node state ONCE for the whole fleet with a constant
	// number of queries (issue #15), then reuse it for the cache refresh, group
	// counts, ring versions and gate evaluations of this tick.
	cache, err := loadRolloutTickCache(database)
	if err != nil {
		return "", err
	}
	_, _ = cache.refreshMembershipWrites(database)
	groups, err := listGroupsWithTickCache(database, cache)
	if err != nil {
		return "", err
	}
	blocked := 0
	autoFrozen := 0
	evalErrors := 0
	for _, g := range groups {
		if g.Orphaned {
			continue
		}
		// Quarantine (id=-1) is a membership/serving policy for untagged nodes,
		// not a deployment ring: it is never evaluated as a gated ring.
		if g.Quarantine {
			continue
		}
		policy, _ := GetRolloutPolicy(database, g.ID)
		if !policy.GateEnabled {
			continue
		}
		prev, _ := GetGroupGate(database, g.ID)
		// Partie B.1: reconcile the version-scoped deployment window (open on a
		// version change, close on target/freeze) so the promotion denominator is
		// stable for the whole roll. The ring version is computed from the single
		// per-tick membership snapshot and memoized per ring.
		curVersion := currentGroupVersionWithCache(database, g.ID, cache)
		_ = reconcileDeploymentWindow(database, driver, g.ID, curVersion, prev)
		// Persist the live decision so the tracking screen / API are consistent
		// even when no node is currently pulling.
		dec, err := ensureGroupGateRefreshedWithCache(database, driver, g.ID, g.Name, curVersion, revision, cache)
		if err != nil {
			// A single ring failing must not leave the rest of the fleet stale
			// (R10): record the error and keep refreshing the other rings.
			evalErrors++
			logs.Warnf("[ROLLOUT] monitor evaluation error for group %q (id=%d): %v", g.Name, g.ID, err)
			continue
		}
		if failureAlreadyReported(database, prev, dec, g.ID) || !dec.Blocked {
			continue
		}
		// Alert only on a transition into a blocked / frozen state, so a ring
		// that stays stuck does not spam a tray notification every tick.
		if !isBlockedGateState(prev.State) {
			// Auto-freeze is a distinct, higher-severity alert: the ring's own
			// failure ratio exceeded the tolerance (not a manual admin freeze,
			// which is already audited by FreezeGroupGate).
			if dec.State == GateStateFrozen && !prev.FrozenManually {
				_ = InsertAudit(database, driver, "system", "rollout.gate.auto_frozen", "group",
					fmt.Sprintf("Deployment ring %q (id=%d) auto-frozen: %s", g.Name, g.ID, dec.Reason), "")
				autoFrozen++
			} else {
				_ = InsertAudit(database, driver, "system", "rollout.gate.blocked", "group",
					fmt.Sprintf("Deployment ring %q (id=%d) blocked: %s", g.Name, g.ID, dec.Reason), "")
				blocked++
			}
		}
	}
	msg := fmt.Sprintf("Rollout monitor: %d ring(s) blocked, %d auto-frozen", blocked, autoFrozen)
	if evalErrors > 0 {
		msg += fmt.Sprintf(", %d evaluation error(s)", evalErrors)
	}
	return msg, nil
}
