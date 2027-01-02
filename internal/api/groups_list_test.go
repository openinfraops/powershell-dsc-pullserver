package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestGroupListHandler covers the read-only group listing that any authenticated
// user may call (changed to be readable by all authenticated users): a non-admin
// gets 200 with only the public fields, an unauthenticated caller gets 401, and
// group writes stay 403 for a non-admin.
func TestGroupListHandler(t *testing.T) {
	db, _ := setupOrphanedDB(t)
	userTok := seedNonAdminToken(t, db)

	// Seed a group with a rule and a member so rule_count/member_count are non-zero.
	gid, err := store.CreateGroup(db, "ring-1", "First ring", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if _, err := store.CreateGroupRule(db, gid, "both", "^SRV-.*$", "env", "prod", 0, true); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('a1', 'SRV-01')`)
	testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id, reason) VALUES ('a1', ?, 'test')`, gid)

	h := GroupListHandler(store.NewGroupStore(db, ""))

	// A non-admin authenticated user gets 200 with only public fields.
	w := httptest.NewRecorder()
	h(w, apiTokenReq(http.MethodGet, "/api/v1/groups", userTok, 0, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("non-admin list: status %d (body=%s)", w.Code, w.Body.String())
	}

	var groups []map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &groups); err != nil {
		t.Fatalf("unmarshal groups: %v", err)
	}
	if len(groups) == 0 {
		t.Fatal("expected at least one group in the list")
	}
	var ring1 map[string]interface{}
	for _, g := range groups {
		for _, banned := range []string{"rules", "members", "dependencies"} {
			if _, ok := g[banned]; ok {
				t.Fatalf("group response must not expose %q key", banned)
			}
		}
		for _, required := range []string{"id", "name"} {
			if _, ok := g[required]; !ok {
				t.Fatalf("group response must expose %q key", required)
			}
		}
		if g["name"] == "ring-1" {
			ring1 = g
		}
	}
	if ring1 == nil {
		t.Fatal("the seeded ring-1 group was not present in the list")
	}
	for _, k := range []string{"description", "position", "rule_count", "member_count"} {
		if _, ok := ring1[k]; !ok {
			t.Fatalf("ring-1 group must expose %q key", k)
		}
	}

	// An unauthenticated caller is refused (the route-level JWT middleware).
	w2 := httptest.NewRecorder()
	jwtAuthForTest(db)(h).ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/api/v1/groups", nil))
	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list: status %d, want 401", w2.Code)
	}

	// Group writes stay admin-only.
	w3 := httptest.NewRecorder()
	GroupCreateHandler(store.NewGroupStore(db, ""))(w3, apiTokenReq(http.MethodPost, "/api/v1/groups", userTok, 0, strings.NewReader(`{"name":"ring-2"}`)))
	if w3.Code != http.StatusForbidden {
		t.Fatalf("non-admin create group: status %d, want 403", w3.Code)
	}
}
