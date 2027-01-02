package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// ---------------------------------------------------------------------------
// Tag-write overlap check (SEC2/F31)
// ---------------------------------------------------------------------------

// tagOverlapResponse writes a 409 listing the rings a node would match if the
// tag were added, so the operator can see the deliberate ambiguity and confirm.
func tagOverlapResponse(w http.ResponseWriter, matched []schema.ResolvedGroup) {
	names := make([]string, 0, len(matched))
	for _, g := range matched {
		names = append(names, g.Name)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":           "tag would make the node match the membership rules of more than one ring; set confirm_overlap=true to confirm",
		"matched_rings":   names,
		"confirm_overlap": true,
	})
}

// assertTagOverlapAllowed returns true when the caller may proceed: either the
// node's tags match the rules of at most one ring, or the caller confirmed the
// overlap (confirm). When it returns false it has already written a 409.
func assertTagOverlapAllowed(w http.ResponseWriter, database *sql.DB, nodeName string, tags map[string][]string, confirm bool) bool {
	matched, err := store.MatchingGroups(database, nodeName, tags)
	if err != nil {
		logs.Errorf("assertTagOverlapAllowed: DB query error: %s", err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return false
	}
	if len(matched) <= 1 {
		return true
	}
	if confirm {
		return true
	}
	tagOverlapResponse(w, matched)
	return false
}

// tagOverlapResponseBulk writes a 409 for a bulk tag that would overlap on one or
// more nodes (SEC2/F31). It lists the affected agents so the operator can see the
// impact and confirm.
func tagOverlapResponseBulk(w http.ResponseWriter, agents []string, key, value string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":           fmt.Sprintf("bulk tag %s=%s would make %d node(s) match the membership rules of more than one ring; set confirm_overlap=true to confirm", key, value, len(agents)),
		"affected_agents": agents,
		"confirm_overlap": true,
	})
}

// assertTagOverlapForAgent returns true when adding key/value to agent's tags is
// allowed: either it does not make the node match rules of more than one ring, or
// the caller confirmed (confirm). When it returns false it has already written a
// 409.
func assertTagOverlapForAgent(w http.ResponseWriter, database *sql.DB, agentID, key, value string, confirm bool) bool {
	matched, err := store.MatchingGroupsAfterTagAdd(database, agentID, key, value)
	if err != nil {
		logs.Errorf("assertTagOverlapForAgent: DB query error: %s", err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return false
	}
	if len(matched) <= 1 {
		return true
	}
	if confirm {
		return true
	}
	tagOverlapResponse(w, matched)
	return false
}

// auditTagOverlapConfirm writes the SEC2/F31 confirmation audit when an admin
// deliberately accepted a tag overlap.
func auditTagOverlapConfirm(r *http.Request, database *sql.DB, agentID, key, value string) {
	_ = store.InsertAudit(database, config.Current.Database.Driver, currentUserEmail(r, database),
		"tag.overlap.confirm", "agent",
		fmt.Sprintf("Admin confirmed an overlapping tag %s=%s on agent %s", key, value, agentID),
		auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
}

// ---------------------------------------------------------------------------
// Rule / position change move preview (SEC2/F31)
// ---------------------------------------------------------------------------

// listActiveAgentIDs returns the ids of every non-deleted agent.
func listActiveAgentIDs(database *sql.DB) ([]string, error) {
	rows, err := database.Query(`SELECT agent_id FROM agents WHERE deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// snapshotResolvedGroups resolves the effective group of every agent (nil when
// none). Forced assignments are resolved like auto ones so a change that only
// reorders auto rules leaves them untouched.
func snapshotResolvedGroups(database *sql.DB, ids []string) map[string]*schema.ResolvedGroup {
	out := make(map[string]*schema.ResolvedGroup, len(ids))
	for _, id := range ids {
		g, _ := store.ResolveAgentGroup(database, id)
		out[id] = g
	}
	return out
}

// countGroupMoves returns (left, entered): the number of nodes that changed
// resolved group, split into those that left a group (before != after, before
// non-nil) and those that entered one (before != after, after non-nil).
func countGroupMoves(before, after map[string]*schema.ResolvedGroup) (left, entered int) {
	for id, b := range before {
		a := after[id]
		if sameResolvedGroup(b, a) {
			continue
		}
		if b != nil {
			left++
		}
		if a != nil {
			entered++
		}
	}
	return left, entered
}

// sameResolvedGroup reports whether two resolved groups are the same (by id; nil
// equals nil).
func sameResolvedGroup(a, b *schema.ResolvedGroup) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.ID == b.ID
}

// applyGroupChangeWithMovePreview applies an admin rule/position change to the
// database and returns the number of nodes whose resolved group changed. When
// that count is above zero and the caller did not confirm, the change is REVERTED
// and a 409 is written with the count (so the operator sees the impact before it
// is committed). When confirmed (or the change moves no node) the change stays.
// The move is audited as group.rule_change with the before/after counts.
func applyGroupChangeWithMovePreview(w http.ResponseWriter, r *http.Request, database *sql.DB, action, detail string, confirm bool, apply, revert func() error) bool {
	ids, err := listActiveAgentIDs(database)
	if err != nil {
		logs.Errorf("applyGroupChangeWithMovePreview: DB query error: %s", err.Error())
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return false
	}
	before := snapshotResolvedGroups(database, ids)

	if err := apply(); err != nil {
		logs.Errorf("applyGroupChangeWithMovePreview: apply: %s", err.Error())
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return false
	}
	after := snapshotResolvedGroups(database, ids)
	left, entered := countGroupMoves(before, after)
	if left > 0 && !confirm {
		// Abort: put the change back and surface the impact.
		_ = revert()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":      fmt.Sprintf("%s would move %d node(s) to another ring; set confirm_change=true to confirm", detail, left),
			"would_move": left,
			"confirm":    true,
		})
		return false
	}
	if left > 0 {
		_ = store.InsertAuditBeforeAfter(database, config.Current.Database.Driver, currentUserEmail(r, database),
			action, "group",
			fmt.Sprintf("%s: %d node(s) left a ring, %d entered one", detail, left, entered),
			strconv.FormatInt(int64(left), 10), strconv.FormatInt(int64(entered), 10), auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
	}
	return true
}
