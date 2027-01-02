package api

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// groupLabel returns a human label for a resolved group, for audit/notification
// messages. A nil group (node not in any group) is rendered as "(none)".
func groupLabel(g *schema.ResolvedGroup) string {
	if g == nil {
		return "(none)"
	}
	return g.Name
}

// auditAgentGroupMove records a change of a node's effective group (a move in
// or out of a group, from the rules or a forced assignment). When the resolved
// group is unchanged it is a no-op. It writes an audit event, raises a
// reviewable notification and marks the node's configuration stale so it
// recompiles against the new group.
func auditAgentGroupMove(database *sql.DB, agentID, actor, ip, trigger string, before, after *schema.ResolvedGroup) {
	beforeName, afterName := groupLabel(before), groupLabel(after)
	if beforeName == afterName {
		return
	}
	_ = store.InsertAuditBeforeAfter(database, config.Current.Database.Driver, actor, "group.move", "agent",
		fmt.Sprintf("Node %s group changed from %s to %s (trigger: %s)", agentID, beforeName, afterName, trigger),
		beforeName, afterName, ip)
	_ = store.InsertOrBumpSecurityNotification(database, config.Current.Database.Driver, "group.node.moved", agentID, actor, "medium",
		fmt.Sprintf("Node %s moved from group %s to %s (trigger: %s)", agentID, beforeName, afterName, trigger),
		time.Now().UTC())
	// A group change makes the node's configuration stale.
	if _, err := database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentID); err != nil {
		logs.Errorf("[GROUPS] Error marking %s for recompilation: %v", agentID, err)
	}
}

// detectAgentGroupMove resolves the node's effective group after a change and
// raises the move audit/notification when it changed since before. It is called
// after a mutation (e.g. a tag set/delete) that may re-classify the node.
func detectAgentGroupMove(database *sql.DB, agentID, actor, ip, trigger string, before *schema.ResolvedGroup) {
	after, err := store.ResolveAgentGroup(database, agentID)
	if err != nil {
		return
	}
	auditAgentGroupMove(database, agentID, actor, ip, trigger, before, after)
}
