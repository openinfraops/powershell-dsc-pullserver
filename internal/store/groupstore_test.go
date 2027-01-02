package store_test

import (
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestGroupStore_CRUD exercises the mutating GroupStore paths (OPT6/F24):
// CreateGroup, UpdateGroup, DeleteGroup and the rule create/update/delete.
func TestGroupStore_CRUD(t *testing.T) {
	database := testutil.SetupMigratedDB(t)
	s := store.NewGroupStore(database, "sqlite")

	gid, err := s.CreateGroup("canary", "", 1)
	if err != nil || gid == 0 {
		t.Fatalf("CreateGroup: id=%d err=%v", gid, err)
	}
	g, err := s.GetGroup(gid)
	if err != nil || g == nil || g.Name != "canary" {
		t.Fatalf("GetGroup: %+v err=%v", g, err)
	}
	if err := s.UpdateGroup(gid, "progressive", "desc", 2); err != nil {
		t.Fatalf("UpdateGroup: %v", err)
	}
	g, _ = s.GetGroup(gid)
	if g.Name != "progressive" || g.Position != 2 {
		t.Fatalf("after update: %+v", g)
	}

	ruleID, err := s.CreateGroupRule(gid, "both", "^node-1$", "env", "prod", 1, true)
	if err != nil || ruleID == 0 {
		t.Fatalf("CreateGroupRule: id=%d err=%v", ruleID, err)
	}
	rule, err := s.GetGroupRule(ruleID)
	if err != nil || rule == nil || rule.TagKey != "env" {
		t.Fatalf("GetGroupRule: %+v err=%v", rule, err)
	}
	if err := s.UpdateGroupRule(ruleID, gid, "tag", "", "team", "a", 1, true); err != nil {
		t.Fatalf("UpdateGroupRule: %v", err)
	}
	rule, _ = s.GetGroupRule(ruleID)
	if rule.MatchOn != "tag" || rule.TagKey != "team" {
		t.Fatalf("after rule update: %+v", rule)
	}

	n, err := s.CountAgentsMatchingGroupRule("tag", "", "team", "a")
	if err != nil || n != 0 {
		t.Fatalf("CountAgentsMatchingGroupRule: n=%d err=%v", n, err)
	}

	groups, err := s.ListGroups()
	if err != nil || len(groups) < 1 {
		t.Fatalf("ListGroups: %+v err=%v", groups, err)
	}
	found := false
	for _, g := range groups {
		if g.ID == gid && g.Name == "progressive" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the created group in ListGroups, got %+v", groups)
	}

	if err := s.DeleteGroupRule(ruleID); err != nil {
		t.Fatalf("DeleteGroupRule: %v", err)
	}
	if rule, _ := s.GetGroupRule(ruleID); rule != nil {
		t.Fatalf("expected rule deleted, got %+v", rule)
	}
	if err := s.DeleteGroup(gid); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	if g, _ := s.GetGroup(gid); g != nil {
		t.Fatalf("expected group deleted, got %+v", g)
	}
}
