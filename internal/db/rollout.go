package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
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
)

const (
	GateEventOpen       = "open"
	GateEventClosed     = "closed"
	GateEventForceOpen  = "force_open"
	GateEventFreeze     = "freeze"
	GateEventAutoFrozen = "auto_frozen"
	GateEventManualOpen = "manual_open"
)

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
	GroupID          int64
	State            string
	Version          string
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
	UpdatedAt        string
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
}

// currentChecksumForConfig returns the sha256 hex of the current MOF for a
// configuration name, or "" when the configuration does not exist.
func currentChecksumForConfig(database *sql.DB, configName string) string {
	if strings.TrimSpace(configName) == "" {
		return ""
	}
	var mof []byte
	if err := database.QueryRow(`SELECT mof_file FROM configuration_model WHERE LOWER(name) = LOWER(?)`, configName).Scan(&mof); err != nil {
		return ""
	}
	sum := sha256.Sum256(mof)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// AgentConfigName returns the configuration name a node is bound to: its first
// linked configuration, or its node name as the fallback (the same fallback the
// GetDscAction path uses). Exported wrapper used by SendReport to record the
// applied configuration.
func AgentConfigName(database *sql.DB, agentID string) string {
	return agentConfigName(database, agentID)
}

// agentConfigName returns the configuration name a node is bound to: its first
// linked configuration, or its node name as the fallback (the same fallback the
// GetDscAction path uses).
func agentConfigName(database *sql.DB, agentID string) string {
	var name string
	if err := database.QueryRow(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ? ORDER BY configuration_name LIMIT 1`, agentID).Scan(&name); err == nil && name != "" {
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
// for a rollout: not in the trash and not in maintenance. Maintenance and
// trashed nodes are excluded from both the denominator and the numerator (so a
// ring never hangs on a node that is deliberately frozen or gone).
func activeGroupMembers(database *sql.DB, groupID int64) ([]groupMember, error) {
	assigns, err := ListGroupMembers(database, groupID)
	if err != nil {
		return nil, err
	}
	var out []groupMember
	for _, a := range assigns {
		var deletedAt, maintenance interface{}
		_ = database.QueryRow(`SELECT deleted_at, maintenance FROM agents WHERE agent_id = ?`, a.AgentID).Scan(&deletedAt, &maintenance)
		if deletedAt != nil {
			continue
		}
		if m, ok := maintenance.(bool); ok && m {
			continue
		}
		if m, ok := maintenance.(int64); ok && m != 0 {
			continue
		}
		out = append(out, groupMember{AgentID: a.AgentID, NodeName: a.NodeName})
	}
	return out, nil
}

// GroupProgress is the computed rollout state of a group: how many active
// members have consumed (applied) the current version and how many validated it
// (applied AND last report Success).
type GroupProgress struct {
	Total     int
	Applied   int
	Validated int
	Failed    int
	Missing   []string
}

// computeGroupProgress evaluates how far a group has rolled out. "applied"
// means the member has consumed the current version (applied_config_checksum ==
// current); "validated" additionally requires the last report to be Success.
func computeGroupProgress(database *sql.DB, groupID int64) (GroupProgress, error) {
	var p GroupProgress
	members, err := activeGroupMembers(database, groupID)
	if err != nil {
		return p, err
	}
	for _, m := range members {
		configName := agentConfigName(database, m.AgentID)
		current := currentChecksumForConfig(database, configName)
		var appliedChecksum string
		var state string
		_ = database.QueryRow(`SELECT COALESCE(applied_config_checksum, ''), COALESCE(state, '') FROM agents WHERE agent_id = ?`, m.AgentID).Scan(&appliedChecksum, &state)
		p.Total++
		if current == "" {
			// No configuration exists yet: the node cannot be validated.
			p.Missing = append(p.Missing, m.NodeName)
			continue
		}
		if appliedChecksum != "" && strings.EqualFold(appliedChecksum, current) {
			p.Applied++
		}
		if strings.EqualFold(appliedChecksum, current) && strings.EqualFold(state, "Success") {
			p.Validated++
		} else {
			p.Missing = append(p.Missing, m.NodeName)
		}
		if strings.EqualFold(state, "Failure") {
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
	_ = logs.WriteLogFile(fmt.Sprintf("WARN [ROLLOUT] Gate evaluation error for group %q (%s): %v", groupName, context, err))
	return GateDecision{Blocked: true, State: GateStateError, GroupName: groupName,
		Reason: fmt.Sprintf("gate evaluation error (%s): %v", context, err)}
}

// RolloutEnabled reports whether the global "deploy by group" master switch is
// on. Exported wrapper for the handlers. On a real evaluation error it returns
// false (the callers must not treat a failure to read the switch as "off").
func RolloutEnabled(database *sql.DB) bool {
	enabled, err := rolloutEnabled(database)
	if err != nil {
		_ = logs.WriteLogFile(fmt.Sprintf("WARN [ROLLOUT] Failed to read rollout master switch: %v", err))
		return false
	}
	return enabled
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
	var gateEnabled int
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
	p.GateEnabled = gateEnabled != 0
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
	_, err := database.Exec(`INSERT INTO group_rollout_policy (group_id, gate_enabled, promotion_mode, promotion_percent, failure_tolerance_percent, observation_minutes, empty_dependency, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(group_id) DO UPDATE SET gate_enabled = excluded.gate_enabled, promotion_mode = excluded.promotion_mode, promotion_percent = excluded.promotion_percent, failure_tolerance_percent = excluded.failure_tolerance_percent, observation_minutes = excluded.observation_minutes, empty_dependency = excluded.empty_dependency, updated_at = ?`,
		p.GroupID, gateEnabled, p.PromotionMode, p.PromotionPercent, p.FailureTolerancePct, p.ObservationMinutes, p.EmptyDependency, now, now)
	return err
}

// GetGroupGate reads the materialized gate state, or a default open gate when
// no row exists yet.
func GetGroupGate(database *sql.DB, groupID int64) (GroupGate, error) {
	var g GroupGate
	err := database.QueryRow(`SELECT group_id, state, COALESCE(version, ''), COALESCE(percent, 100), COALESCE(applied_members, 0), COALESCE(validated_members, 0), COALESCE(total_members, 0), blocking_group_id, COALESCE(blocking_reason, ''), COALESCE(missing_nodes, ''), COALESCE(forced_version, ''), COALESCE(forced_by, ''), COALESCE(forced_reason, ''), COALESCE(forced_at, ''), COALESCE(frozen_manually, 0), COALESCE(updated_at, '')
		FROM group_gate WHERE group_id = ?`, groupID).Scan(
		&g.GroupID, &g.State, &g.Version, &g.Percent, &g.AppliedMembers, &g.ValidatedMembers, &g.TotalMembers,
		&g.BlockingGroupID, &g.BlockingReason, &g.MissingNodes, &g.ForcedVersion, &g.ForcedBy, &g.ForcedReason, &g.ForcedAt, &g.FrozenManually, &g.UpdatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return GroupGate{GroupID: groupID, State: GateStateOpen, Percent: 100}, nil
		}
		return g, err
	}
	return g, nil
}

// setGroupGateState upserts the materialized gate row.
func setGroupGateState(database *sql.DB, driver string, g GroupGate) error {
	now := NowValue(driver)
	_, err := database.Exec(`INSERT INTO group_gate (group_id, state, version, percent, applied_members, validated_members, total_members, blocking_group_id, blocking_reason, missing_nodes, forced_version, forced_by, forced_reason, forced_at, frozen_manually, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(group_id) DO UPDATE SET state = excluded.state, version = excluded.version, percent = excluded.percent, applied_members = excluded.applied_members, validated_members = excluded.validated_members, total_members = excluded.total_members, blocking_group_id = excluded.blocking_group_id, blocking_reason = excluded.blocking_reason, missing_nodes = excluded.missing_nodes, forced_version = excluded.forced_version, forced_by = excluded.forced_by, forced_reason = excluded.forced_reason, forced_at = excluded.forced_at, frozen_manually = excluded.frozen_manually, updated_at = ?`,
		g.GroupID, g.State, g.Version, g.Percent, g.AppliedMembers, g.ValidatedMembers, g.TotalMembers,
		g.BlockingGroupID, g.BlockingReason, g.MissingNodes, g.ForcedVersion, g.ForcedBy, g.ForcedReason, g.ForcedAt, g.FrozenManually, now, now)
	return err
}

// SetAgentServedConfig records the configuration name + checksum a node was
// served in the last GetDscAction (the optimistic "in flight" value).
func SetAgentServedConfig(database *sql.DB, agentID, configName, checksum string) error {
	_, err := database.Exec(`UPDATE agents SET served_config_name = ?, served_config_checksum = ? WHERE agent_id = ?`, nullIfEmpty(configName), nullIfEmpty(checksum), agentID)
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
func SetAgentAppliedConfigTx(tx *sql.Tx, driver, agentID, configName, checksum string) error {
	now := NowValue(driver)
	_, err := tx.Exec(`UPDATE agents SET applied_config_name = ?, applied_config_checksum = ?, applied_at = ? WHERE agent_id = ?`, nullIfEmpty(configName), nullIfEmpty(checksum), now, agentID)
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

// AddGroupDependency inserts a dependency edge (group depends_on dep). It
// rejects a self-dependency and any change that would create a cycle.
func AddGroupDependency(database *sql.DB, groupID, dependsOn int64) error {
	if groupID == dependsOn {
		return fmt.Errorf("a group cannot depend on itself")
	}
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
// already reaches groupID via existing edges).
func ensureNoCycleFrom(database *sql.DB, groupID, dependsOn int64) error {
	seen := map[int64]bool{}
	var dfs func(int64) bool
	dfs = func(node int64) bool {
		if node == groupID {
			return true
		}
		if seen[node] {
			return false
		}
		seen[node] = true
		deps, err := ListGroupDependencies(database, node)
		if err != nil {
			return false
		}
		for _, d := range deps {
			if dfs(d) {
				return true
			}
		}
		return false
	}
	if dfs(dependsOn) {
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

// evaluateGroupGate computes the gate decision for a group.
func evaluateGroupGate(database *sql.DB, groupID int64, groupName string) (GateDecision, error) {
	policy, err := GetRolloutPolicy(database, groupID)
	if err != nil {
		return gateErrorDecision(groupName, "rollout policy", err), nil
	}
	if !policy.GateEnabled {
		return GateDecision{Blocked: false, State: GateStateOpen, GroupName: groupName}, nil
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
		return GateDecision{Blocked: true, State: GateStateFrozen, GroupName: groupName,
			Reason: fmt.Sprintf("group %q is frozen by an administrator", groupName)}, nil
	}
	// A version-scoped force keeps the gate open for the current version.
	if cur.State == GateStateForcedOpen && cur.ForcedVersion != "" && cur.ForcedVersion == currentGroupVersion(database, groupID) {
		return GateDecision{Blocked: false, State: GateStateForcedOpen, GroupName: groupName}, nil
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
	// Dependencies must be satisfied at promotion_percent.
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
			// An upstream ring with no active member (all nodes in maintenance /
			// trash, or no matching rule — e.g. a name-pattern typo) must NOT be
			// silently treated as satisfied: that would release the version to the
			// dependent ring. Close it (default) unless the policy explicitly opts
			// into treating an empty ring as open.
			if policy.EmptyDependency == EmptyDependencyOpen {
				continue
			}
			return GateDecision{Blocked: true, State: GateStateClosed, GroupName: groupName,
				Reason: fmt.Sprintf("blocked by empty group %q: no active member (empty_dependency=%s)", depName, EmptyDependencyDefault)}, nil
		}
		percent := float64(depProgress.Validated) / float64(depProgress.Total) * 100
		if percent < policy.PromotionPercent {
			reason := fmt.Sprintf("blocked by %q: %.0f%% validated (%d/%d) < %.0f%%", depName, percent, depProgress.Validated, depProgress.Total, policy.PromotionPercent)
			if len(depProgress.Missing) > 0 {
				reason += "; awaiting: " + strings.Join(depProgress.Missing, ", ")
			}
			return GateDecision{Blocked: true, State: GateStateClosed, GroupName: groupName, Reason: reason, Percent: percent}, nil
		}
	}
	// Manual promotion mode: the gate stays closed until an admin approves the
	// current version.
	if policy.PromotionMode == "manual" {
		return GateDecision{Blocked: true, State: GateStateManualWait, GroupName: groupName,
			Reason: fmt.Sprintf("group %q requires manual promotion approval", groupName)}, nil
	}
	return GateDecision{Blocked: false, State: GateStateOpen, GroupName: groupName}, nil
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
		policy, err := GetRolloutPolicy(database, g.ID)
		if err != nil {
			return gateErrorDecision("Orphaned", "rollout policy for group "+g.Name, err), nil
		}
		if !policy.GateEnabled {
			continue
		}
		progress, err := computeGroupProgress(database, g.ID)
		if err != nil {
			return gateErrorDecision("Orphaned", "progress for group "+g.Name, err), nil
		}
		if progress.Total == 0 {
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
// is used to scope a forced open to a specific release.
func currentGroupVersion(database *sql.DB, groupID int64) string {
	members, err := activeGroupMembers(database, groupID)
	if err != nil {
		return ""
	}
	var parts []string
	for _, m := range members {
		configName := agentConfigName(database, m.AgentID)
		parts = append(parts, configName+":"+currentChecksumForConfig(database, configName))
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// ---------------------------------------------------------------------------
// Force / freeze (admin actions, audited + historized)
// ---------------------------------------------------------------------------

// ForceGroupGateOpen records an admin approval that opens a group's gate for the
// current version, with a mandatory reason. It is version-scoped: when the
// group moves to a newer version, the force no longer applies and the gate
// re-evaluates automatically.
func ForceGroupGateOpen(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("a justification is required to force the gate open")
	}
	version := currentGroupVersion(database, groupID)
	now := NowValue(driver)
	_, err := database.Exec(`INSERT INTO group_gate (group_id, state, version, forced_version, forced_by, forced_reason, forced_at, frozen_manually, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
ON CONFLICT(group_id) DO UPDATE SET state = excluded.state, version = excluded.version, forced_version = excluded.forced_version, forced_by = excluded.forced_by, forced_reason = excluded.forced_reason, forced_at = excluded.forced_at, frozen_manually = 0, updated_at = ?`,
		groupID, GateStateForcedOpen, version, version, nullIfEmpty(actor), nullIfEmpty(reason), now, now, now)
	if err != nil {
		return err
	}
	_ = RecordGateEvent(database, driver, groupID, GateEventForceOpen, reason, actor, version, 100)
	_ = InsertAudit(database, driver, actor, "rollout.gate.force", "group",
		fmt.Sprintf("Forced gate open for group id=%d version=%s justify=%q", groupID, version, reason), "")
	return nil
}

// ManualOpenGroupGate approves a manual-promotion ring (promotion_mode=manual).
func ManualOpenGroupGate(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	return ForceGroupGateOpen(database, driver, groupID, actor, reason)
}

// FreezeGroupGate freezes a group's gate: its nodes stop receiving the config
// (rollback / stop) until unfrozen by an admin.
func FreezeGroupGate(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("a justification is required to freeze the gate")
	}
	now := NowValue(driver)
	_, err := database.Exec(`INSERT INTO group_gate (group_id, state, frozen_manually, updated_at) VALUES (?, ?, 1, ?)
ON CONFLICT(group_id) DO UPDATE SET state = ?, frozen_manually = 1, updated_at = ?`,
		groupID, GateStateFrozen, now, GateStateFrozen, now)
	if err != nil {
		return err
	}
	_ = RecordGateEvent(database, driver, groupID, GateEventFreeze, reason, actor, "", 0)
	_ = InsertAudit(database, driver, actor, "rollout.gate.manual_freeze", "group",
		fmt.Sprintf("Froze gate for group id=%d justify=%q", groupID, reason), "")
	return nil
}

// UnfreezeGroupGate clears a manual freeze, returning the gate to automatic
// evaluation.
func UnfreezeGroupGate(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	now := NowValue(driver)
	_, err := database.Exec(`INSERT INTO group_gate (group_id, state, updated_at) VALUES (?, ?, ?)
ON CONFLICT(group_id) DO UPDATE SET state = ?, forced_version = NULL, forced_by = NULL, forced_reason = NULL, forced_at = NULL, frozen_manually = 0, updated_at = ?`,
		groupID, GateStateOpen, now, GateStateOpen, now)
	if err != nil {
		return err
	}
	_ = RecordGateEvent(database, driver, groupID, GateEventOpen, reason, actor, "", 0)
	return nil
}

// RecordGateEvent appends a gate event to the append-only history.
func RecordGateEvent(database *sql.DB, driver string, groupID int64, action, reason, actor, version string, percent float64) error {
	now := NowValue(driver)
	_, err := database.Exec(`INSERT INTO group_gate_events (group_id, action, reason, actor, version, percent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		groupID, action, nullIfEmpty(reason), nullIfEmpty(actor), nullIfEmpty(version), percent, now)
	return err
}

// ListGroupGateEvents returns the gate history for a group, newest first.
func ListGroupGateEvents(database *sql.DB, groupID int64, limit int) ([]GateEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := database.Query(`SELECT id, group_id, action, COALESCE(reason, ''), COALESCE(actor, ''), COALESCE(version, ''), COALESCE(percent, 0), COALESCE(created_at, '') FROM group_gate_events WHERE group_id = ? ORDER BY id DESC LIMIT ?`, groupID, limit)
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

// ensureGroupGateRefreshed recomputes and persists a group's gate state. It is
// used by the rollout monitor to drive promotion and alerts without a node pull.
func ensureGroupGateRefreshed(database *sql.DB, driver string, groupID int64, groupName string) (GateDecision, error) {
	dec, err := evaluateGroupGate(database, groupID, groupName)
	if err != nil {
		return dec, err
	}
	g, _ := GetGroupGate(database, groupID)
	g.State = dec.State
	g.GroupID = groupID
	if dec.State == GateStateOpen || dec.State == GateStateForcedOpen {
		g.Percent = 100
		g.BlockingReason = ""
		g.BlockingGroupID = nil
		g.MissingNodes = ""
	} else {
		g.BlockingReason = dec.Reason
		g.Percent = dec.Percent
	}
	_ = setGroupGateState(database, driver, g)
	return dec, nil
}

// isBlockedGateState reports whether a gate decision state keeps the ring closed
// (so nodes are frozen) as opposed to open / forced-open.
func isBlockedGateState(state string) bool {
	switch state {
	case GateStateClosed, GateStateFrozen, GateStateManualWait, GateStateError:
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
func RunRolloutMonitor(database *sql.DB, driver string) (string, error) {
	enabled, err := rolloutEnabled(database)
	if err != nil {
		return "", err
	}
	if !enabled {
		return "Rollout monitor: global deploy-by-group switch is off, skipping", nil
	}
	groups, err := ListGroups(database)
	if err != nil {
		return "", err
	}
	blocked := 0
	autoFrozen := 0
	for _, g := range groups {
		if g.Orphaned {
			continue
		}
		policy, _ := GetRolloutPolicy(database, g.ID)
		if !policy.GateEnabled {
			continue
		}
		prev, _ := GetGroupGate(database, g.ID)
		dec, err := evaluateGroupGate(database, g.ID, g.Name)
		if err != nil {
			return "", err
		}
		// Persist the live decision so the tracking screen / API are consistent
		// even when no node is currently pulling.
		_, _ = ensureGroupGateRefreshed(database, driver, g.ID, g.Name)

		if !dec.Blocked {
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
	return msg, nil
}
