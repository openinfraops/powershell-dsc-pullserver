package dsc

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// collisionDetectionWindowMinutes is the window (in minutes) during which two
// distinct identities presenting the same node_name are considered "live" at
// the same time, hence in collision. 0 disables window detection
// (no collision is reported).
//
// This threshold is intentionally a constant for this pass (focused on
// auditing); it may be promoted to a runtime setting (dsc_settings table) to
// make it tunable at runtime.
const collisionDetectionWindowMinutes = 5

// NodeActor identifies the actor of a DSC record: the node itself. There is no
// human user in this flow, so its agent_id is used.
func NodeActor(agentId string) string {
	if agentId == "" {
		return "node"
	}
	return "node:" + agentId
}

// auditNodeIdentityOverwrite records an identity overwrite: an already
// registered agent (same agent_id) sees its certificate thumbprint replaced by
// another (re-registration, renewal, or takeover). It records the old and new
// thumbprints, the IP address, the registration type (used policy) and the date
// (created by InsertAudit).
func auditNodeIdentityOverwrite(database *sql.DB, driver, agentId, nodeName, oldThumb, newThumb, regType, ip string) {
	if oldThumb == "" || strings.EqualFold(oldThumb, newThumb) {
		return
	}
	details := fmt.Sprintf(
		"Identity overwrite for node_name=%s agent_id=%s: certificate thumbprint changed %s -> %s (registration_type=%s)",
		nodeName, agentId, oldThumb, newThumb, regType,
	)
	_ = store.InsertAuditBeforeAfter(database, driver, NodeActor(agentId), "agent.overwrite", "agent", details, oldThumb, newThumb, ip)
	logs.Infof("[IDENTITY] %s", details)
}

// auditNodeNameCollision records a name collision: a node_name is claimed by a
// different live identity (other agent_id, other thumbprint) within the
// collisionDetectionWindowMinutes window.
func auditNodeNameCollision(database *sql.DB, driver, agentId, nodeName, existingAgentId, existingThumb, newThumb, ip string) {
	details := fmt.Sprintf(
		"Name collision on node_name=%s: live agent %s (thumbprint %s) vs incoming agent %s (thumbprint %s)",
		nodeName, existingAgentId, existingThumb, agentId, newThumb,
	)
	_ = store.InsertAudit(database, driver, NodeActor(agentId), "agent.collision", "agent", details, ip)
	logs.Warnf("[IDENTITY] %s", details)
}

// AuditAgentIdentityMerge records the identity merge of an ephemeral node: an
// existing row (same node_name, non-persistent) has been replaced by a new
// identity (agent_id + thumbprint) on re-registration. The assigned tags and
// configurations are kept; the old certificate is rejected (the thumbprint
// changed).
func AuditAgentIdentityMerge(database *sql.DB, driver, oldAgentID, newAgentID, nodeName, newThumb, ip string) {
	details := fmt.Sprintf(
		"Ephemeral identity merge for node_name=%s: agent_id %s -> %s (certificate_thumbprint=%s)",
		nodeName, oldAgentID, newAgentID, newThumb,
	)
	_ = store.InsertAudit(database, driver, NodeActor(newAgentID), "agent.identity_merge", "agent", details, ip)
	logs.Infof("[IDENTITY] %s", details)
}

// DetectAndAuditIdentityChange analyzes the incoming registration and records
// identity overwrites / name collisions. It must be called BEFORE the upsert:
// the old thumbprint is read from the pre-modification state.
//
//   - isNewNode: the agent_id did not exist yet in the database.
//   - tempAgentID: non-empty if the node comes from a TEMP pre-enrollment.
//     In that case the identity replaces a placeholder, not another live
//     identity: no name collision is triggered.
func DetectAndAuditIdentityChange(database *sql.DB, driver, agentId, nodeName, newThumb, regType, ip string, isNewNode bool, tempAgentID string) {
	if database == nil || strings.TrimSpace(nodeName) == "" {
		return
	}

	// --- Case A: overwrite of the thumbprint of an already registered agent ---
	if !isNewNode {
		var oldThumb string
		found, err := store.QueryOptional(database.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, agentId), &oldThumb)
		if err != nil {
			// Do not silently drop a real read error: log it so the overwrite
			// audit cannot be mistaken for "no previous certificate".
			logs.Errorf("[REGISTER][IDENTITY] read previous thumbprint for agent %s: %v", agentId, err)
		}
		if !found {
			oldThumb = "" // agent row absent; nothing to compare
		}
		auditNodeIdentityOverwrite(database, driver, agentId, nodeName, oldThumb, newThumb, regType, ip)
	}

	// --- Case B: name collision with another live identity ---
	// A TEMP pre-enrollment only materializes the placeholder of the same
	// node: we exclude TEMP rows so as not to trigger on ourselves.
	if tempAgentID != "" {
		return
	}
	rows, err := database.Query(`
		SELECT agent_id, certificate_thumbprint, COALESCE(last_communication, registered_at)
		FROM agents
		WHERE node_name = ? AND agent_id != ? AND agent_id NOT LIKE 'TEMP-%' AND deleted_at IS NULL`,
		nodeName, agentId)
	if err != nil {
		return
	}

	// We first collect the collisions then close the cursor: the audit writes
	// (InsertAudit) use the same connection, and a ":memory:" pool with a single
	// connection would deadlock if the cursor remained open.
	type collisionHit struct {
		id, thumb string
	}
	var hits []collisionHit
	now := time.Now().UTC()
	for rows.Next() {
		var existingID, existingThumb string
		var lastSeen interface{}
		if err := rows.Scan(&existingID, &existingThumb, &lastSeen); err != nil {
			continue
		}
		// Same thumbprint => same physical identity re-enrolling (e.g. the
		// node lost its agent_id but kept its certificate): not a collision.
		if strings.EqualFold(existingThumb, newThumb) {
			continue
		}
		if identityIsLive(lastSeen, now) {
			hits = append(hits, collisionHit{id: existingID, thumb: existingThumb})
		}
	}
	rows.Close()

	for _, h := range hits {
		auditNodeNameCollision(database, driver, agentId, nodeName, h.id, h.thumb, newThumb, ip)
	}
}

// identityIsLive determines whether an identity is still "live" (has
// communicated within the collisionDetectionWindowMinutes window). When the
// freshness cannot be established (missing or unparseable value), the identity
// is considered live as a precaution: the goal is not to hide a collision,
// possibly at the cost of an extra audit entry.
func identityIsLive(lastSeen interface{}, now time.Time) bool {
	if collisionDetectionWindowMinutes <= 0 {
		return false
	}
	window := time.Duration(collisionDetectionWindowMinutes) * time.Minute
	if lastSeen == nil {
		return true // caution
	}
	switch v := lastSeen.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return true // caution
		}
		if t, err := time.Parse("2006-01-02 15:04:05", v); err == nil {
			return now.Sub(t) <= window
		}
		return true // not parseable => caution
	case time.Time:
		return now.Sub(v) <= window
	default:
		return true // caution
	}
}
