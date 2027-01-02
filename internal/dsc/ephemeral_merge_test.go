package dsc

import (
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// TestRegisterHandler_EphemeralMergeReplacesIdentity covers the core of the merge:
// an ephemeral node (persistent=0) that re-registers under the same node_name with
// a new agent_id and a new thumbprint. The old identity is replaced (agent_id +
// thumbprint), the assigned tags and configurations are kept, the node remains
// non-persistent and the old thumbprint is no longer registered (old cert rejected).
func TestRegisterHandler_EphemeralMergeReplacesIdentity(t *testing.T) {
	database := testutil.SetupReregServerDB(t)
	const oldAgentID = "old-ephemeral-agent"
	const newAgentID = "33333333-4444-5555-6666-777777777777"

	// Existing ephemeral node (persistent=0): same node_name, old thumbprint, an admin
	// tag and an assigned configuration.
	testutil.SeedPersistentAgent(t, database, oldAgentID, dscRegNodeName, "oldthumb", "compliant", false, nil)
	testutil.MustExec(t, database, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, ?, ?)`, oldAgentID, "environment", "prod")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, oldAgentID, dscRegConfigName)

	body := testutil.ReregPayload(dscRegNodeName, "newthumb")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, newAgentID, body, "test-registration-key"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on ephemeral identity merge, got %d (body=%s)", w.Code, w.Body.String())
	}

	// The old ephemeral row must have been replaced (removed).
	var oldCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, oldAgentID).Scan(&oldCount)
	if oldCount != 0 {
		t.Fatalf("expected old ephemeral agent row removed, got %d", oldCount)
	}

	// The new row carries the new identity and remains non-persistent.
	var state, nodeName, storedThumb string
	var persistent bool
	if err := database.QueryRow(`SELECT state, node_name, certificate_thumbprint, persistent FROM agents WHERE agent_id = ?`, newAgentID).Scan(&state, &nodeName, &storedThumb, &persistent); err != nil {
		t.Fatalf("query merged agent: %v", err)
	}
	if state != "pending_apply" {
		t.Fatalf("expected state pending_apply after merge, got %q", state)
	}
	if nodeName != dscRegNodeName {
		t.Fatalf("expected node_name %q, got %q", dscRegNodeName, nodeName)
	}
	if storedThumb != "newthumb" {
		t.Fatalf("expected thumbprint replaced to newthumb, got %q", storedThumb)
	}
	if persistent {
		t.Fatalf("merged node must remain non-persistent (ephemeral)")
	}

	// No duplicate: a single agent under this node_name.
	var nameCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE node_name = ? AND deleted_at IS NULL`, dscRegNodeName).Scan(&nameCount)
	if nameCount != 1 {
		t.Fatalf("expected exactly 1 live agent for node_name %q, got %d", dscRegNodeName, nameCount)
	}

	// Admin tag kept on the new identity.
	var tagCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agent_tags WHERE agent_id = ? AND tag_key = 'environment' AND tag_value = 'prod'`, newAgentID).Scan(&tagCount)
	if tagCount != 1 {
		t.Fatalf("expected admin tag preserved on merged identity, got %d", tagCount)
	}

	// Assigned configuration kept.
	var cfgCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?`, newAgentID, dscRegConfigName).Scan(&cfgCount)
	if cfgCount != 1 {
		t.Fatalf("expected assigned config preserved on merged identity, got %d", cfgCount)
	}

	// Old thumbprint no longer registered => the old cert is rejected.
	if ok, _ := store.IsCertificateThumbprintRegistered(database, "oldthumb"); ok {
		t.Fatalf("old certificate thumbprint must be rejected after the swap")
	}
	if ok, _ := store.IsCertificateThumbprintRegistered(database, "newthumb"); !ok {
		t.Fatalf("new certificate thumbprint must be registered")
	}

	// The merge is audited.
	if n := testutil.CountAuditAction(t, database, "agent.identity_merge"); n != 1 {
		t.Fatalf("expected 1 identity_merge audit, got %d", n)
	}
}

// TestRegisterHandler_PersistentNodeNotMerged: acceptance #1 — a persistent node
// cannot be converted to ephemeral by a registration request. The merge only
// targets persistent=0 rows.
func TestRegisterHandler_PersistentNodeNotMerged(t *testing.T) {
	database := testutil.SetupReregServerDB(t)
	const oldAgentID = "persistent-agent"
	const newAgentID = "44444444-5555-6666-7777-888888888888"

	testutil.SeedPersistentAgent(t, database, oldAgentID, dscRegNodeName, "oldthumb", "compliant", true, nil)

	body := testutil.ReregPayload(dscRegNodeName, "newthumb")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, newAgentID, body, "test-registration-key"))

	// The original persistent node must remain persistent (not converted).
	var persistent bool
	if err := database.QueryRow(`SELECT persistent FROM agents WHERE agent_id = ?`, oldAgentID).Scan(&persistent); err != nil {
		t.Fatalf("query persistent node: %v", err)
	}
	if !persistent {
		t.Fatalf("persistent node must not be converted to ephemeral")
	}

	// No ephemeral row must exist for this node_name.
	var ephCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE node_name = ? AND persistent = 0 AND deleted_at IS NULL`, dscRegNodeName).Scan(&ephCount)
	if ephCount != 0 {
		t.Fatalf("expected no ephemeral row for a persistent node_name, got %d", ephCount)
	}
}

// TestRegisterHandler_EphemeralMergeDeniedByPolicy: the merge respects the
// ephemeral node re-registration policy. In deny mode, the merge is refused (403)
// and the old row remains intact.
func TestRegisterHandler_EphemeralMergeDeniedByPolicy(t *testing.T) {
	database := testutil.SetupReregServerDB(t)
	testutil.SetEphemeralReregMode(t, database, "deny")
	const oldAgentID = "old-ephemeral-agent"
	const newAgentID = "55555555-6666-7777-8888-999999999999"

	testutil.SeedPersistentAgent(t, database, oldAgentID, dscRegNodeName, "oldthumb", "compliant", false, nil)

	body := testutil.ReregPayload(dscRegNodeName, "newthumb")
	w := httptest.NewRecorder()
	RegisterHandler(database)(w, testutil.NewRegisterRequest(t, newAgentID, body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when ephemeral re-registration is denied, got %d (body=%s)", w.Code, w.Body.String())
	}

	// The old ephemeral row must remain intact (no merge).
	var oldCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, oldAgentID).Scan(&oldCount)
	if oldCount != 1 {
		t.Fatalf("expected old ephemeral row intact after deny, got %d", oldCount)
	}
}
