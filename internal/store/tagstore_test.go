package store_test

import (
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestTagStore_SetDeleteAndListTags exercises the mutating TagStore paths
// (OPT6/F24): SetAgentTag writes a value, DeleteAgentTag removes one value,
// DeleteAllAgentTags clears every tag, and DistinctTagKeys lists the keys.
func TestTagStore_SetDeleteAndListTags(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`CREATE TABLE agent_tags (
		agent_id TEXT NOT NULL,
		tag_key TEXT NOT NULL,
		tag_value TEXT NOT NULL,
		PRIMARY KEY (agent_id, tag_key, tag_value)
	)`); err != nil {
		t.Fatalf("create agent_tags: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, testAgentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	s := store.NewTagStore(database, "sqlite")

	if err := s.SetAgentTag(testAgentID, "environment", "prod"); err != nil {
		t.Fatalf("SetAgentTag: %v", err)
	}
	if err := s.SetAgentTag(testAgentID, "environment", "dev"); err != nil {
		t.Fatalf("SetAgentTag 2: %v", err)
	}
	if err := s.SetAgentTag(testAgentID, "team", "a"); err != nil {
		t.Fatalf("SetAgentTag 3: %v", err)
	}

	tags, err := s.GetAgentTags(testAgentID)
	if err != nil {
		t.Fatalf("GetAgentTags: %v", err)
	}
	if len(tags["environment"]) != 2 || len(tags["team"]) != 1 {
		t.Fatalf("unexpected tags: %+v", tags)
	}

	keys, err := s.DistinctTagKeys()
	if err != nil || len(keys) != 2 {
		t.Fatalf("DistinctTagKeys: keys=%v err=%v", keys, err)
	}

	// Delete one value, then the remaining.
	if err := s.DeleteAgentTag(testAgentID, "environment", "dev"); err != nil {
		t.Fatalf("DeleteAgentTag: %v", err)
	}
	tags, _ = s.GetAgentTags(testAgentID)
	if len(tags["environment"]) != 1 {
		t.Fatalf("expected environment to have 1 value after delete, got %+v", tags)
	}
	if err := s.DeleteAllAgentTags(testAgentID); err != nil {
		t.Fatalf("DeleteAllAgentTags: %v", err)
	}
	tags, _ = s.GetAgentTags(testAgentID)
	if len(tags) != 0 {
		t.Fatalf("expected no tags after delete-all, got %+v", tags)
	}
}

// TestTagStore_MarkAgentNeedsRecompileAndNodeName exercises the shared tag-write
// effect (config staleness) and the node-name read.
func TestTagStore_MarkAgentNeedsRecompileAndNodeName(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, testAgentID, "NODE"); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	s := store.NewTagStore(database, "sqlite")

	if err := s.MarkAgentNeedsRecompile(testAgentID); err != nil {
		t.Fatalf("MarkAgentNeedsRecompile: %v", err)
	}
	var n int
	if err := database.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, testAgentID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("needs_recompile = %d, err=%v", n, err)
	}

	name, found, err := s.NodeName(testAgentID)
	if err != nil || !found || name != "NODE" {
		t.Fatalf("NodeName: name=%q found=%v err=%v", name, found, err)
	}
	if _, found, err := s.NodeName("00000000-0000-0000-0000-000000000000"); err != nil || found {
		t.Fatalf("NodeName on missing row: found=%v err=%v", found, err)
	}
}
