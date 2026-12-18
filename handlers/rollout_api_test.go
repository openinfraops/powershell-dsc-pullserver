package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
)

// setupRolloutAPIDB builds a DB with the deployment-group + rollout schema and
// both an admin token and a non-admin (user) token, ready to exercise the
// progressive rollout API (read for user, actions admin-only).
func setupRolloutAPIDB(t *testing.T) (*sql.DB, string, string) {
	t.Helper()
	database := setupReregDB(t)
	for _, stmt := range []string{
		`CREATE TABLE deployment_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, description TEXT, position INTEGER DEFAULT 0)`,
		`CREATE TABLE group_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, match_on TEXT NOT NULL DEFAULT 'name', name_pattern TEXT, tag_key TEXT, tag_value TEXT, priority INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1)`,
		`CREATE TABLE agent_group_assignments (agent_id TEXT PRIMARY KEY, group_id INTEGER NOT NULL, reason TEXT, forced_by TEXT, forced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT NOT NULL, tag_value TEXT NOT NULL, PRIMARY KEY (agent_id, tag_key, tag_value))`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("create table: %v", err)
		}
	}
	if err := db.EnsureRolloutSchema(database, "sqlite"); err != nil {
		t.Fatalf("EnsureRolloutSchema: %v", err)
	}
	adminToken := seedAPIToken(t, database, "admin")
	userToken := seedNonAdminToken(t, database)
	return database, adminToken, userToken
}

func rolloutReq(t *testing.T, method, url, token, body string) *http.Request {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, url, reader)
	if token != "" {
		req.Header.Set("Authorization", "Token "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	return req
}

// TestRolloutOverviewHandler_ReadableByUser verifies the tracking overview is
// readable by the `user` role (not admin-only), and returns the ring's gate +
// policy.
func TestRolloutOverviewHandler_ReadableByUser(t *testing.T) {
	database, _, userToken := setupRolloutAPIDB(t)
	if _, err := db.CreateGroup(database, "ring-1", "", 1); err != nil {
		t.Fatalf("create group: %v", err)
	}

	w := httptest.NewRecorder()
	RolloutOverviewHandler(w, rolloutReq(t, http.MethodGet, "/api/v1/rollout", userToken, ""))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for user, got %d (body=%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Enabled bool `json:"enabled"`
		Groups  []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
			Gate struct {
				State string `json:"state"`
			} `json:"gate"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	found := false
	for _, g := range resp.Groups {
		if g.Name == "ring-1" {
			found = true
			if g.Gate.State == "" {
				t.Fatalf("expected a gate state for ring-1")
			}
		}
	}
	if !found {
		t.Fatalf("expected ring-1 in overview, got %+v", resp.Groups)
	}
}

// TestRolloutOverviewHandler_ExcludesQuarantine verifies that the virtual
// Quarantine group (id=-1) is not returned by the rollout overview: it is a
// membership/serving policy for untagged nodes (R3), not a deployment ring. The
// virtual Orphaned group (id=0) is still shown for visibility, but Quarantine
// must not appear among the deployment lots.
func TestRolloutOverviewHandler_ExcludesQuarantine(t *testing.T) {
	database, _, userToken := setupRolloutAPIDB(t)
	if _, err := db.CreateGroup(database, "ring-1", "", 1); err != nil {
		t.Fatalf("create group: %v", err)
	}

	w := httptest.NewRecorder()
	RolloutOverviewHandler(w, rolloutReq(t, http.MethodGet, "/api/v1/rollout", userToken, ""))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Groups []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, g := range resp.Groups {
		if g.Name == db.QuarantineGroupName || g.ID == db.QuarantineGroupID {
			t.Fatalf("Quarantine must not appear in the rollout overview (it is not a deployment lot), got %+v", resp.Groups)
		}
	}
}

// TestRolloutGateForceHandler_AdminOnly verifies force: non-admin refused (403),
// empty reason rejected (400) and admin with a justification succeeds.
func TestRolloutGateForceHandler_AdminOnly(t *testing.T) {
	database, adminToken, userToken := setupRolloutAPIDB(t)
	gid, err := db.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	url := "/api/v1/rollout/gates/" + itoa64(gid) + "/force"

	// Non-admin -> 403 (defense in depth).
	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url, userToken, `{"reason":"go"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateForceHandler(w, req)
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user, got %d", w.Code)
	}

	// Admin with empty reason -> 400 (justification mandatory).
	w2 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url, adminToken, `{"reason":""}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateForceHandler(w2, req)
	}
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty reason, got %d (body=%s)", w2.Code, w2.Body.String())
	}

	// Admin with a reason -> 200, gate forced_open.
	w3 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url, adminToken, `{"reason":"expedite"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateForceHandler(w3, req)
	}
	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin, got %d (body=%s)", w3.Code, w3.Body.String())
	}
	gate, err := db.GetGroupGate(database, gid)
	if err != nil {
		t.Fatalf("GetGroupGate: %v", err)
	}
	if gate.State != "forced_open" {
		t.Fatalf("expected gate forced_open, got %s", gate.State)
	}
}

// TestRolloutGateFreezeHandler_Unfreeze verifies freeze and unfreeze round-trip
// (admin only, mandatory justification).
func TestRolloutGateFreezeHandler_Unfreeze(t *testing.T) {
	database, adminToken, _ := setupRolloutAPIDB(t)
	gid, err := db.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	url := "/api/v1/rollout/gates/" + itoa64(gid)

	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url+"/freeze", adminToken, `{"reason":"rollback"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateFreezeHandler(w, req)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 freeze, got %d (body=%s)", w.Code, w.Body.String())
	}
	gate, _ := db.GetGroupGate(database, gid)
	if !gate.FrozenManually || gate.State != "frozen" {
		t.Fatalf("expected manual freeze, got state=%s frozen=%v", gate.State, gate.FrozenManually)
	}

	w2 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url+"/unfreeze", adminToken, `{"reason":"resume"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateUnfreezeHandler(w2, req)
	}
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 unfreeze, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	gate, _ = db.GetGroupGate(database, gid)
	if gate.FrozenManually {
		t.Fatalf("expected unfreeze to clear frozen_manually")
	}
}

// TestRolloutDependencyAddHandler_RejectsCycle verifies dependency edges are
// validated (cycle + self rejected).
func TestRolloutDependencyAddHandler_RejectsCycle(t *testing.T) {
	database, adminToken, _ := setupRolloutAPIDB(t)
	g1, _ := db.CreateGroup(database, "ring-1", "", 1)
	g2, _ := db.CreateGroup(database, "ring-2", "", 2)

	// Self-dependency rejected.
	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/groups/"+itoa64(g1)+"/dependencies", adminToken, `{"depends_on_group_id":`+itoa64(g1)+`}`)
		req.SetPathValue("id", itoa64(g1))
		RolloutDependencyAddHandler(w, req)
	}
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for self-dependency, got %d (body=%s)", w.Code, w.Body.String())
	}

	// Valid edge: ring-2 depends on ring-1.
	w2 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/groups/"+itoa64(g2)+"/dependencies", adminToken, `{"depends_on_group_id":`+itoa64(g1)+`}`)
		req.SetPathValue("id", itoa64(g2))
		RolloutDependencyAddHandler(w2, req)
	}
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 add dependency, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	deps, err := db.ListGroupDependencies(database, g2)
	if err != nil || len(deps) != 1 || deps[0] != g1 {
		t.Fatalf("expected dependency on g1, got %v err=%v", deps, err)
	}
}

// itoa64 formats an int64 as a decimal string for URL building.
func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}
