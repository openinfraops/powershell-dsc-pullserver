package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// TestRolloutOverviewHandler_R8NonAdminBlanksSensitiveFields verifies R8 (SEC3/
// F14): a non-admin (user) role still sees the rollout counts and the gate state,
// but the administrator-only fields (forced_by, forced_reason, missing_nodes) are
// blank; an admin role sees them unchanged.
func TestRolloutOverviewHandler_R8NonAdminBlanksSensitiveFields(t *testing.T) {
	database, adminToken, userToken := setupRolloutAPIDB(t)
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	// Materialize a gate row with administrator-only fields set and some counts.
	if _, err := database.Exec(`INSERT INTO group_gate (group_id, state, version, percent, applied_members, validated_members, total_members, missing_nodes, forced_by, forced_reason)
		VALUES (?, 'forced_open', '1.0.0', 100, 3, 3, 3, 'node-a,node-b', 'admin@example.com', 'expedite')
		ON CONFLICT(group_id) DO UPDATE SET state=excluded.state, version=excluded.version, percent=excluded.percent, applied_members=excluded.applied_members, validated_members=excluded.validated_members, total_members=excluded.total_members, missing_nodes=excluded.missing_nodes, forced_by=excluded.forced_by, forced_reason=excluded.forced_reason`, gid); err != nil {
		t.Fatalf("seed gate: %v", err)
	}

	// Non-admin: counts + state present, sensitive fields blank.
	w := httptest.NewRecorder()
	RolloutOverviewHandler(store.NewRolloutStore(database, ""))(w, rolloutReq(t, http.MethodGet, "/api/v1/rollout", userToken, ""))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for user, got %d (body=%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Groups []struct {
			Name string `json:"name"`
			Gate struct {
				State        string `json:"state"`
				TotalMembers int    `json:"total_members"`
				MissingNodes string `json:"missing_nodes"`
				ForcedBy     string `json:"forced_by"`
				ForcedReason string `json:"forced_reason"`
			} `json:"gate"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var gate *struct {
		State        string `json:"state"`
		TotalMembers int    `json:"total_members"`
		MissingNodes string `json:"missing_nodes"`
		ForcedBy     string `json:"forced_by"`
		ForcedReason string `json:"forced_reason"`
	}
	for i := range resp.Groups {
		if resp.Groups[i].Name == "ring-1" {
			gate = &resp.Groups[i].Gate
			break
		}
	}
	if gate == nil {
		t.Fatalf("expected ring-1 in overview")
	}
	if gate.State == "" || gate.TotalMembers != 3 {
		t.Fatalf("counts/state must be present for non-admin, got state=%q total=%d", gate.State, gate.TotalMembers)
	}
	if gate.MissingNodes != "" || gate.ForcedBy != "" || gate.ForcedReason != "" {
		t.Fatalf("sensitive fields must be blank for non-admin, got missing=%q forcedBy=%q forcedReason=%q", gate.MissingNodes, gate.ForcedBy, gate.ForcedReason)
	}

	// Admin: sensitive fields unchanged.
	w2 := httptest.NewRecorder()
	RolloutOverviewHandler(store.NewRolloutStore(database, ""))(w2, rolloutReq(t, http.MethodGet, "/api/v1/rollout", adminToken, ""))
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	var resp2 struct {
		Groups []struct {
			Name string `json:"name"`
			Gate struct {
				MissingNodes string `json:"missing_nodes"`
				ForcedBy     string `json:"forced_by"`
				ForcedReason string `json:"forced_reason"`
			} `json:"gate"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("unmarshal admin: %v", err)
	}
	var adm *struct {
		MissingNodes string `json:"missing_nodes"`
		ForcedBy     string `json:"forced_by"`
		ForcedReason string `json:"forced_reason"`
	}
	for i := range resp2.Groups {
		if resp2.Groups[i].Name == "ring-1" {
			adm = &resp2.Groups[i].Gate
			break
		}
	}
	if adm == nil || adm.MissingNodes != "node-a,node-b" || adm.ForcedBy != "admin@example.com" || adm.ForcedReason != "expedite" {
		t.Fatalf("admin must see sensitive fields unchanged, got missing=%q forcedBy=%q forcedReason=%q", adm.MissingNodes, adm.ForcedBy, adm.ForcedReason)
	}
}

// TestRolloutGateEventsHandler_R8NonAdminDropsActorDetails verifies R8 (SEC3/
// F14): a non-admin role still gets the gate event type, state and timestamp, but
// the actor and the reason are dropped; an admin role sees them.
func TestRolloutGateEventsHandler_R8NonAdminDropsActorDetails(t *testing.T) {
	database, adminToken, userToken := setupRolloutAPIDB(t)
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if err := store.RecordGateEvent(database, "sqlite", gid, "forced_open", "expedite", "admin@example.com", "1.0.0", 100); err != nil {
		t.Fatalf("record event: %v", err)
	}
	url := "/api/v1/rollout/gates/" + itoa64(gid) + "/events"

	// Non-admin: action/version/percent/CreatedAt present, Reason + Actor dropped.
	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodGet, url, userToken, "")
		req.SetPathValue("id", itoa64(gid))
		RolloutGateEventsHandler(store.NewRolloutStore(database, ""))(w, req)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for user, got %d (body=%s)", w.Code, w.Body.String())
	}
	var events []map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &events); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	e := events[0]
	if e["Action"] != "forced_open" || e["Version"] != "1.0.0" {
		t.Fatalf("event type/state must be present, got %+v", e)
	}
	if _, ok := e["Actor"]; ok {
		t.Fatalf("actor must be dropped for non-admin, got %+v", e)
	}
	if _, ok := e["Reason"]; ok {
		t.Fatalf("reason must be dropped for non-admin, got %+v", e)
	}

	// Admin: actor and reason present.
	w2 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodGet, url, adminToken, "")
		req.SetPathValue("id", itoa64(gid))
		RolloutGateEventsHandler(store.NewRolloutStore(database, ""))(w2, req)
	}
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	var events2 []map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &events2); err != nil {
		t.Fatalf("unmarshal admin: %v", err)
	}
	if events2[0]["Actor"] != "admin@example.com" || events2[0]["Reason"] != "expedite" {
		t.Fatalf("admin must see actor and reason, got %+v", events2[0])
	}
}
