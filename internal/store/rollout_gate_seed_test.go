package store

import (
	"database/sql"
	"strings"
)

// Test support: seeds a complete group_gate row. Production code never writes the
// whole row (see saveGateEvaluation): each writer only updates its own columns.

// mssqlNullableTime converts a timestamp string read back through a
// COALESCE(col, ”) (so a SQL NULL became "") into a value bindable into a SQL
// Server DATETIME parameter: NULL for empty, a time.Time otherwise. Binding the
// raw string would make SQL Server implicitly convert nvarchar->datetime under
// the session DATEFORMAT, which fails with error 242 for a day-of-month > 12.
func mssqlNullableTime(s string) interface{} {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if ts, ok := parseDBTimeString(s); ok {
		return ts.UTC()
	}
	return nil
}

// setGroupGateState upserts the materialized gate row.
func setGroupGateState(database *sql.DB, driver string, g GroupGate) error {
	now := NowValue(driver)
	if IsMSSQL(driver) {
		// SQL Server: MERGE (no ON CONFLICT), and the reserved [percent] column
		// must be bracketed. g.ForcedAt is a string read back through
		// COALESCE(forced_at, ''), so it is converted to a time.Time (or NULL)
		// before binding into the forced_at DATETIME column (error 242 otherwise).
		forcedAt := mssqlNullableTime(g.ForcedAt)
		approvedAt := mssqlNullableTime(g.ApprovedAt)
		_, err := database.Exec(`MERGE group_gate AS t
USING (SELECT ? AS group_id) AS s ON t.group_id = s.group_id
WHEN MATCHED THEN UPDATE SET state = ?, version = ?, config_revision = ?, [percent] = ?, applied_members = ?, validated_members = ?, total_members = ?, blocking_group_id = ?, blocking_reason = ?, missing_nodes = ?, forced_version = ?, forced_by = ?, forced_reason = ?, forced_at = ?, frozen_manually = ?, deploying_version = ?, approved_version = ?, approved_by = ?, approved_at = ?, approved_reason = ?, updated_at = ?
WHEN NOT MATCHED THEN INSERT (group_id, state, version, config_revision, [percent], applied_members, validated_members, total_members, blocking_group_id, blocking_reason, missing_nodes, forced_version, forced_by, forced_reason, forced_at, frozen_manually, deploying_version, approved_version, approved_by, approved_at, approved_reason, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
			g.GroupID,
			g.State, nullIfEmpty(g.Version), g.ConfigRevision, g.Percent, g.AppliedMembers, g.ValidatedMembers, g.TotalMembers,
			g.BlockingGroupID, g.BlockingReason, g.MissingNodes, g.ForcedVersion, g.ForcedBy, g.ForcedReason, forcedAt, g.FrozenManually, nullIfEmpty(g.DeployingVersion), nullIfEmpty(g.ApprovedVersion), nullIfEmpty(g.ApprovedBy), approvedAt, nullIfEmpty(g.ApprovedReason), now,
			g.GroupID,
			g.State, nullIfEmpty(g.Version), g.ConfigRevision, g.Percent, g.AppliedMembers, g.ValidatedMembers, g.TotalMembers,
			g.BlockingGroupID, g.BlockingReason, g.MissingNodes, g.ForcedVersion, g.ForcedBy, g.ForcedReason, forcedAt, g.FrozenManually, nullIfEmpty(g.DeployingVersion), nullIfEmpty(g.ApprovedVersion), nullIfEmpty(g.ApprovedBy), approvedAt, nullIfEmpty(g.ApprovedReason), now)
		return err
	}
	_, err := database.Exec(`INSERT INTO group_gate (group_id, state, version, config_revision, percent, applied_members, validated_members, total_members, blocking_group_id, blocking_reason, missing_nodes, forced_version, forced_by, forced_reason, forced_at, frozen_manually, deploying_version, approved_version, approved_by, approved_at, approved_reason, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(group_id) DO UPDATE SET state = excluded.state, version = excluded.version, config_revision = excluded.config_revision, percent = excluded.percent, applied_members = excluded.applied_members, validated_members = excluded.validated_members, total_members = excluded.total_members, blocking_group_id = excluded.blocking_group_id, blocking_reason = excluded.blocking_reason, missing_nodes = excluded.missing_nodes, forced_version = excluded.forced_version, forced_by = excluded.forced_by, forced_reason = excluded.forced_reason, forced_at = excluded.forced_at, frozen_manually = excluded.frozen_manually, deploying_version = excluded.deploying_version, approved_version = excluded.approved_version, approved_by = excluded.approved_by, approved_at = excluded.approved_at, approved_reason = excluded.approved_reason, updated_at = ?`,
		g.GroupID, g.State, nullIfEmpty(g.Version), g.ConfigRevision, g.Percent, g.AppliedMembers, g.ValidatedMembers, g.TotalMembers,
		g.BlockingGroupID, g.BlockingReason, g.MissingNodes, g.ForcedVersion, g.ForcedBy, g.ForcedReason, g.ForcedAt, g.FrozenManually, nullIfEmpty(g.DeployingVersion), nullIfEmpty(g.ApprovedVersion), nullIfEmpty(g.ApprovedBy), g.ApprovedAt, nullIfEmpty(g.ApprovedReason), now, now)
	return err
}
