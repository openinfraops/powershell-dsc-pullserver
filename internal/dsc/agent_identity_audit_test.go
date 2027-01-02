package dsc

import (
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestNodeActor covers the actor string used when a node, not a human user, is
// the subject of an audit row.
func TestNodeActor(t *testing.T) {
	cases := []struct {
		agentID string
		want    string
	}{
		{"", "node"},
		{"agent-1", "node:agent-1"},
		{"TEMP-abc", "node:TEMP-abc"},
	}
	for _, c := range cases {
		if got := NodeActor(c.agentID); got != c.want {
			t.Errorf("NodeActor(%q) = %q, want %q", c.agentID, got, c.want)
		}
	}
}

// TestAuditAgentIdentityMerge writes an identity-merge audit row and asserts the
// action name, the target and the actor (node:<newAgentID>) recorded in the
// `audit` table.
func TestAuditAgentIdentityMerge(t *testing.T) {
	db := testutil.SetupIdentityAuditDB(t)

	AuditAgentIdentityMerge(db, "sqlite", "oldAgent", "newAgent", "node-1", "thumb-123", "10.0.0.1")

	if n := testutil.CountAuditAction(t, db, "agent.identity_merge"); n != 1 {
		t.Fatalf("expected 1 agent.identity_merge audit row, got %d", n)
	}

	var userEmail, action, target, details, ip string
	err := db.QueryRow(`SELECT user_email, action, target, details, ip_address FROM audit WHERE action = 'agent.identity_merge'`).
		Scan(&userEmail, &action, &target, &details, &ip)
	if err != nil {
		t.Fatalf("read identity_merge audit row: %v", err)
	}

	if action != "agent.identity_merge" {
		t.Errorf("action = %q, want agent.identity_merge", action)
	}
	if target != "agent" {
		t.Errorf("target = %q, want agent", target)
	}
	// The actor is the node, identified by its (new) agent_id.
	if userEmail != "node:newAgent" {
		t.Errorf("actor (user_email) = %q, want node:newAgent", userEmail)
	}
	if ip != "10.0.0.1" {
		t.Errorf("ip_address = %q, want 10.0.0.1", ip)
	}
	// Details carry the merge mapping and the new certificate thumbprint.
	for _, want := range []string{"node_name=node-1", "oldAgent", "newAgent", "thumb-123"} {
		if !strings.Contains(details, want) {
			t.Errorf("details %q missing %q", details, want)
		}
	}
}

// TestAuditAgentIdentityMergeEmptyActor uses an empty newAgentID, which the
// merge flow could in principle pass; NodeActor maps it to the bare "node".
func TestAuditAgentIdentityMergeEmptyActor(t *testing.T) {
	db := testutil.SetupIdentityAuditDB(t)

	AuditAgentIdentityMerge(db, "sqlite", "oldAgent", "", "node-2", "thumb-2", "10.0.0.2")

	var userEmail string
	err := db.QueryRow(`SELECT user_email FROM audit WHERE action = 'agent.identity_merge'`).Scan(&userEmail)
	if err != nil {
		t.Fatalf("read identity_merge audit row: %v", err)
	}
	if userEmail != "node" {
		t.Errorf("actor = %q, want node", userEmail)
	}
}
