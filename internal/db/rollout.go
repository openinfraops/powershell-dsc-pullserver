package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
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
	// GateStatePaused is not persisted: it is the pull-time decision a global
	// pause yields (B.2). The monitor keeps computing the real state; the pull
	// applies pause on top, so the UI can display the real state too.
	GateStatePaused = "paused"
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
		       COALESCE(a.state, '')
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
		agentID, nodeName, configName, appliedChecksum, state string
	}
	var members []memberInput
	for rows.Next() {
		var m memberInput
		if err := rows.Scan(&m.agentID, &m.nodeName, &m.configName, &m.appliedChecksum, &m.state); err != nil {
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
		p.Total++
		// agentConfigName falls back to the node name when no configuration is
		// linked; mirror that here.
		if strings.TrimSpace(configName) == "" {
			configName = nodeName
		}
		cs, ok := current[configName]
		if !ok {
			cs = currentChecksumForConfig(database, configName)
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
		if applied && strings.EqualFold(state, "Success") {
			p.Validated++
		} else {
			p.Missing = append(p.Missing, nodeName)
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

// GroupDeploymentPaused reports whether the global deploy-by-group pause is on.
// Exported for the handlers / UI. On a read error it returns false (a transient
// failure must not silently pause the rollout).
func GroupDeploymentPaused(database *sql.DB) bool {
	paused, err := groupDeploymentPaused(database)
	if err != nil {
		return false
	}
	return paused
}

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
	err := database.QueryRow(`SELECT group_id, state, COALESCE(version, ''), COALESCE(config_revision, 0), COALESCE(percent, 100), COALESCE(applied_members, 0), COALESCE(validated_members, 0), COALESCE(total_members, 0), blocking_group_id, COALESCE(blocking_reason, ''), COALESCE(missing_nodes, ''), COALESCE(forced_version, ''), COALESCE(forced_by, ''), COALESCE(forced_reason, ''), COALESCE(forced_at, ''), COALESCE(frozen_manually, 0), COALESCE(deploying_version, ''), COALESCE(updated_at, '')
		FROM group_gate WHERE group_id = ?`, groupID).Scan(
		&g.GroupID, &g.State, &g.Version, &g.ConfigRevision, &g.Percent, &g.AppliedMembers, &g.ValidatedMembers, &g.TotalMembers,
		&g.BlockingGroupID, &g.BlockingReason, &g.MissingNodes, &g.ForcedVersion, &g.ForcedBy, &g.ForcedReason, &g.ForcedAt, &g.FrozenManually, &g.DeployingVersion, &g.UpdatedAt)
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
	_, err := database.Exec(`INSERT INTO group_gate (group_id, state, version, config_revision, percent, applied_members, validated_members, total_members, blocking_group_id, blocking_reason, missing_nodes, forced_version, forced_by, forced_reason, forced_at, frozen_manually, deploying_version, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(group_id) DO UPDATE SET state = excluded.state, version = excluded.version, config_revision = excluded.config_revision, percent = excluded.percent, applied_members = excluded.applied_members, validated_members = excluded.validated_members, total_members = excluded.total_members, blocking_group_id = excluded.blocking_group_id, blocking_reason = excluded.blocking_reason, missing_nodes = excluded.missing_nodes, forced_version = excluded.forced_version, forced_by = excluded.forced_by, forced_reason = excluded.forced_reason, forced_at = excluded.forced_at, frozen_manually = excluded.frozen_manually, deploying_version = excluded.deploying_version, updated_at = ?`,
		g.GroupID, g.State, nullIfEmpty(g.Version), g.ConfigRevision, g.Percent, g.AppliedMembers, g.ValidatedMembers, g.TotalMembers,
		g.BlockingGroupID, g.BlockingReason, g.MissingNodes, g.ForcedVersion, g.ForcedBy, g.ForcedReason, g.ForcedAt, g.FrozenManually, nullIfEmpty(g.DeployingVersion), now, now)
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
	// R3 — only real deployment rings (positive group ids) may participate in a
	// dependency edge. The virtual groups (Orphaned id=0, Quarantine id=-1) are
	// serving buckets, not rollout rings, so they can be neither a dependent nor
	// a dependency.
	if groupID <= 0 || dependsOn <= 0 {
		return fmt.Errorf("dependencies are only allowed between real deployment rings (positive group ids); the virtual Orphaned/Quarantine groups cannot be a dependency")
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
	policy, err := GetRolloutPolicy(database, resolved.ID)
	if err != nil {
		return gateErrorDecision(resolved.Name, "rollout policy", err), nil
	}
	// A ring whose gate is disabled runs open (legacy behaviour); it must not be
	// held back by a stale persisted gate state.
	if !policy.GateEnabled {
		return GateDecision{Blocked: false, State: GateStateOpen, GroupName: resolved.Name}, nil
	}
	dec, err := readPersistedGate(database, resolved.ID, resolved.Name)
	if err != nil {
		return dec, err
	}
	// Global pause (B.2): a clean stop that suspends every ring without opening
	// the gate. Precedence is force > per-ring freeze > pause > gate state, so a
	// forced-open or manually frozen ring is NOT overridden by the pause (an
	// explicit admin action wins over the global pause).
	if !isBlockedGateState(dec.State) && dec.State != GateStateForcedOpen {
		paused, perr := groupDeploymentPaused(database)
		if perr != nil {
			return gateErrorDecision(resolved.Name, "rollout pause", perr), nil
		}
		if paused {
			return GateDecision{Blocked: true, State: GateStatePaused, GroupName: resolved.Name,
				Reason: fmt.Sprintf("group %q is globally paused", resolved.Name)}, nil
		}
	}
	return dec, nil
}

// currentConfigRevision returns the global configuration revision counter
// (dsc_settings.config_revision). It is bumped on every configuration publish,
// and the rollout monitor stamps each persisted gate decision with the revision
// it saw, so the pull path can reject a decision that predates a publish (R10)
// at O(1) cost — independent of ring size. A missing column / row (a legacy DB
// before the counter, or a test without the column) yields 0.
func currentConfigRevision(database *sql.DB) int64 {
	var rev int64
	if err := database.QueryRow(`SELECT config_revision FROM dsc_settings WHERE id = 1`).Scan(&rev); err != nil {
		// Fail open on the counter itself is safe: when the counter does not
		// exist it stays 0, so a decision stamped 0 is never wrongly rejected.
		return 0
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
	if global.AppConfig != nil && global.AppConfig.DSCPullServer.RolloutMonitorIntervalMins > 0 {
		intervalMin = global.AppConfig.DSCPullServer.RolloutMonitorIntervalMins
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
	if !isBlockedGateState(state) && configRevision != currentRevision {
		return false, "persisted decision is for a different configuration version"
	}
	return true, ""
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
	err := database.QueryRow(`SELECT group_id, state, COALESCE(version, ''), COALESCE(config_revision, 0), COALESCE(percent, 100),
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
			return gateErrorDecision(groupName, "no persisted gate decision", err), nil
		}
		return gateErrorDecision(groupName, "read group gate", err), nil
	}
	// A persisted decision that is stale (older than the bound) or computed for a
	// different configuration revision must not release the ring (R10): fail closed
	// and let the monitor refresh it. The revision is compared at O(1) cost.
	if ok, reason := persistedGateFreshness(rev, state, configRevision, updatedAt); !ok {
		return GateDecision{Blocked: true, State: GateStateError, GroupName: groupName,
			Reason: fmt.Sprintf("group %q: %s", groupName, reason)}, nil
	}
	return GateDecision{
		Blocked:   isBlockedGateState(state),
		State:     state,
		Reason:    blockingReason,
		GroupName: groupName,
		Percent:   percent,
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
		WHERE p.group_id IS NULL OR p.gate_enabled = 1`)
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
				Reason: "orphans wait for a gated deployment ring"}, nil
		}
		// A gated ring persisted open but stale / for a different revision must not
		// open the orphan ring (R10): fail closed.
		if ok, reason := persistedGateFreshness(rev, state.String, configRevision, updatedAt); !ok {
			return GateDecision{Blocked: true, State: GateStateClosed, GroupName: "Orphaned",
				Reason: fmt.Sprintf("orphans wait: gated ring id=%d %s", groupID, reason)}, nil
		}
	}
	if err := rows.Err(); err != nil {
		return gateErrorDecision("Orphaned", "list group gates", err), nil
	}
	return GateDecision{Blocked: false, State: GateStateOpen, GroupName: "Orphaned"}, nil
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
// Version-scoped deployment window (Partie B.1)
// ---------------------------------------------------------------------------

// windowMemberIDs returns the active agent ids of a ring from the cached
// membership (agents.effective_group_id), used to pin the deployment window. It
// excludes deleted and maintenance nodes, matching the progress semantics.
func windowMemberIDs(database *sql.DB, groupID int64) ([]string, error) {
	rows, err := database.Query(`SELECT agent_id FROM agents WHERE effective_group_id = ? AND deleted_at IS NULL AND COALESCE(maintenance, 0) = 0`, groupID)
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
	for _, id := range ids {
		if _, err := database.Exec(`INSERT INTO ring_deployment_members (group_id, version, agent_id) VALUES (?, ?, ?)`, groupID, version, id); err != nil {
			return err
		}
	}
	// Upsert the deploying_version marker (the row may not exist yet on the first
	// tick of a version), without disturbing state/percent.
	_, err = database.Exec(`INSERT INTO group_gate (group_id, deploying_version) VALUES (?, ?)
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

// ForceGroupGateOpen records an admin approval that opens a group's gate for the
// current version, with a mandatory reason. It is version-scoped: when the
// group moves to a newer version, the force no longer applies and the gate
// re-evaluates automatically.
func ForceGroupGateOpen(database *sql.DB, driver string, groupID int64, actor, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("a justification is required to force the gate open")
	}
	version := currentGroupVersion(database, groupID)
	// Stamp the current global configuration revision too, so the forced-open
	// decision is not rejected by the pull path as "for a different version" (R10)
	// until the next publish actually invalidates it.
	revision := currentConfigRevision(database)
	now := NowValue(driver)
	_, err := database.Exec(`INSERT INTO group_gate (group_id, state, version, config_revision, forced_version, forced_by, forced_reason, forced_at, frozen_manually, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
ON CONFLICT(group_id) DO UPDATE SET state = excluded.state, version = excluded.version, config_revision = excluded.config_revision, forced_version = excluded.forced_version, forced_by = excluded.forced_by, forced_reason = excluded.forced_reason, forced_at = excluded.forced_at, frozen_manually = 0, updated_at = ?`,
		groupID, GateStateForcedOpen, version, revision, version, nullIfEmpty(actor), nullIfEmpty(reason), now, now, now)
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
// The version argument is the configuration version the decision was computed
// for (currentGroupVersion for that ring); it is persisted so the forced-open
// path can scope a force to a specific release. The revision argument is the
// current global configuration revision (currentConfigRevision), persisted so the
// pull path can reject a decision that predates a published version (R10) at
// O(1) cost.
func ensureGroupGateRefreshed(database *sql.DB, driver string, groupID int64, groupName, version string, revision int64) (GateDecision, error) {
	dec, err := evaluateGroupGate(database, groupID, groupName)
	if err != nil {
		return dec, err
	}
	g, _ := GetGroupGate(database, groupID)
	g.State = dec.State
	g.GroupID = groupID
	g.Version = version
	g.ConfigRevision = revision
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

func RunRolloutMonitor(database *sql.DB, driver string) (string, error) {
	enabled, err := rolloutEnabled(database)
	if err != nil {
		return "", err
	}
	if !enabled {
		return "Rollout monitor: global deploy-by-group switch is off, skipping", nil
	}
	// Keep the cached membership (used by the pull path) in sync with the live
	// rules, bounded to a batch per tick (tunable via the database settings).
	_, _ = refreshMembershipCache(database, RolloutMembershipRefreshBatch(database))
	groups, err := ListGroups(database)
	if err != nil {
		return "", err
	}
	// The global configuration revision is read once per tick (O(1)) and stamped
	// on every ring's persisted decision, so a later publish invalidates them all
	// (R10) at O(1) cost on the pull path.
	revision := currentConfigRevision(database)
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
		// stable for the whole roll. currentGroupVersion is O(ring), computed once
		// per ring per tick (the monitor is allowed to be O(ring); the pull path
		// must not be).
		curVersion := currentGroupVersion(database, g.ID)
		_ = reconcileDeploymentWindow(database, driver, g.ID, curVersion, prev)
		dec, err := evaluateGroupGate(database, g.ID, g.Name)
		if err != nil {
			// A single ring failing must not leave the rest of the fleet stale
			// (R10): record the error and keep refreshing the other rings.
			evalErrors++
			logs.WriteLogFile(fmt.Sprintf("WARN [ROLLOUT] monitor evaluation error for group %q (id=%d): %v", g.Name, g.ID, err))
			continue
		}
		// Persist the live decision so the tracking screen / API are consistent
		// even when no node is currently pulling.
		_, _ = ensureGroupGateRefreshed(database, driver, g.ID, g.Name, curVersion, revision)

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
	if evalErrors > 0 {
		msg += fmt.Sprintf(", %d evaluation error(s)", evalErrors)
	}
	return msg, nil
}
