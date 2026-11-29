package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-dsc-pull/internal/db"
)

// setupMergeDB construit une base pour tester la fusion d'identité éphémère :
// la base de ré-enregistrement (agents, dsc_settings, audit,
// agent_configurations) complétée des tables enfants ré-attachées par
// replaceAgentIdentity (agent_tags, agent_ips, node_properties).
func setupMergeDB(t *testing.T) *sql.DB {
	t.Helper()
	database := setupReregDB(t)
	for _, stmt := range []string{
		`CREATE TABLE agent_tags (agent_id TEXT, tag TEXT)`,
		`CREATE TABLE agent_ips (agent_id TEXT)`,
		`CREATE TABLE node_properties (node_id TEXT)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create child table: %v", err)
		}
	}
	return database
}

// TestRegisterHandler_EphemeralMergeReplacesIdentity couvre le cœur de la
// fusion : un nœud éphémère (persistent=0) qui se ré-enregistre sous le même
// node_name avec un nouvel agent_id et une nouvelle empreinte. L'ancienne
// identité est remplacée (agent_id + empreinte), les tags et configurations
// assignés sont conservés, le nœud reste non persistant et l'ancienne empreinte
// n'est plus enregistrée (ancien certificat rejeté).
func TestRegisterHandler_EphemeralMergeReplacesIdentity(t *testing.T) {
	database := setupMergeDB(t)
	const oldAgentID = "old-ephemeral-agent"
	const newAgentID = "33333333-4444-5555-6666-777777777777"

	// Nœud éphémère existant (persistent=0) : même node_name, ancienne empreinte,
	// un tag admin et une configuration assignée.
	seedPersistentAgent(t, database, oldAgentID, dscRegNodeName, "oldthumb", "compliant", false, nil)
	mustExec(t, database, `INSERT INTO agent_tags (agent_id, tag) VALUES (?, ?)`, oldAgentID, "environment=prod")
	mustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, oldAgentID, dscRegConfigName)

	body := reregPayload(dscRegNodeName, "newthumb")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, newAgentID, body, "test-registration-key"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on ephemeral identity merge, got %d (body=%s)", w.Code, w.Body.String())
	}

	// L'ancienne ligne éphémère doit avoir été remplacée (supprimée).
	var oldCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, oldAgentID).Scan(&oldCount)
	if oldCount != 0 {
		t.Fatalf("expected old ephemeral agent row removed, got %d", oldCount)
	}

	// La nouvelle ligne porte la nouvelle identité et reste non persistante.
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

	// Pas de doublon : un seul agent sous ce node_name.
	var nameCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE node_name = ? AND deleted_at IS NULL`, dscRegNodeName).Scan(&nameCount)
	if nameCount != 1 {
		t.Fatalf("expected exactly 1 live agent for node_name %q, got %d", dscRegNodeName, nameCount)
	}

	// Tag admin conservé sur la nouvelle identité.
	var tagCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agent_tags WHERE agent_id = ? AND tag = ?`, newAgentID, "environment=prod").Scan(&tagCount)
	if tagCount != 1 {
		t.Fatalf("expected admin tag preserved on merged identity, got %d", tagCount)
	}

	// Configuration assignée conservée.
	var cfgCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?`, newAgentID, dscRegConfigName).Scan(&cfgCount)
	if cfgCount != 1 {
		t.Fatalf("expected assigned config preserved on merged identity, got %d", cfgCount)
	}

	// Ancienne empreinte n'est plus enregistrée => l'ancien certificat est rejeté.
	if ok, _ := db.IsCertificateThumbprintRegistered(database, "oldthumb"); ok {
		t.Fatalf("old certificate thumbprint must be rejected after the swap")
	}
	if ok, _ := db.IsCertificateThumbprintRegistered(database, "newthumb"); !ok {
		t.Fatalf("new certificate thumbprint must be registered")
	}

	// La fusion est tracée.
	if n := countAuditAction(t, database, "agent.identity_merge"); n != 1 {
		t.Fatalf("expected 1 identity_merge audit, got %d", n)
	}
}

// TestRegisterHandler_PersistentNodeNotMerged : acceptation #1 — un nœud
// persistant ne peut pas être converti en éphémère par une requête
// d'enregistrement. La fusion ne cible que les lignes persistent=0.
func TestRegisterHandler_PersistentNodeNotMerged(t *testing.T) {
	database := setupMergeDB(t)
	const oldAgentID = "persistent-agent"
	const newAgentID = "44444444-5555-6666-7777-888888888888"

	seedPersistentAgent(t, database, oldAgentID, dscRegNodeName, "oldthumb", "compliant", true, nil)

	body := reregPayload(dscRegNodeName, "newthumb")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, newAgentID, body, "test-registration-key"))

	// Le nœud persistant d'origine doit rester persistant (non converti).
	var persistent bool
	if err := database.QueryRow(`SELECT persistent FROM agents WHERE agent_id = ?`, oldAgentID).Scan(&persistent); err != nil {
		t.Fatalf("query persistent node: %v", err)
	}
	if !persistent {
		t.Fatalf("persistent node must not be converted to ephemeral")
	}

	// Aucune ligne éphémère ne doit exister pour ce node_name.
	var ephCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE node_name = ? AND persistent = 0 AND deleted_at IS NULL`, dscRegNodeName).Scan(&ephCount)
	if ephCount != 0 {
		t.Fatalf("expected no ephemeral row for a persistent node_name, got %d", ephCount)
	}
}

// TestRegisterHandler_EphemeralMergeDeniedByPolicy : la fusion respecte la
// politique de ré-enregistrement des nœuds éphémères. En mode deny, la fusion
// est refusée (403) et l'ancienne ligne reste intacte.
func TestRegisterHandler_EphemeralMergeDeniedByPolicy(t *testing.T) {
	database := setupMergeDB(t)
	setEphemeralReregMode(t, database, "deny")
	const oldAgentID = "old-ephemeral-agent"
	const newAgentID = "55555555-6666-7777-8888-999999999999"

	seedPersistentAgent(t, database, oldAgentID, dscRegNodeName, "oldthumb", "compliant", false, nil)

	body := reregPayload(dscRegNodeName, "newthumb")
	w := httptest.NewRecorder()
	RegisterHandler(w, newRegisterRequest(t, newAgentID, body, "test-registration-key"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when ephemeral re-registration is denied, got %d (body=%s)", w.Code, w.Body.String())
	}

	// L'ancienne ligne éphémère doit rester intacte (pas de fusion).
	var oldCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, oldAgentID).Scan(&oldCount)
	if oldCount != 1 {
		t.Fatalf("expected old ephemeral row intact after deny, got %d", oldCount)
	}
}
