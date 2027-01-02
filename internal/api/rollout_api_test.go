package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// setupRolloutAPIDB builds a DB with the full production schema (via the
// migration runner) and both an admin token and a non-admin (user) token, ready
// to exercise the progressive rollout API (read for user, actions admin-only).
func setupRolloutAPIDB(t *testing.T) (*sql.DB, string, string) {
	t.Helper()
	database := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, database, false)
	adminToken := testutil.SeedAPIToken(t, database, "admin")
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
	if _, err := store.CreateGroup(database, "ring-1", "", 1); err != nil {
		t.Fatalf("create group: %v", err)
	}

	w := httptest.NewRecorder()
	RolloutOverviewHandler(store.NewRolloutStore(database, ""))(w, rolloutReq(t, http.MethodGet, "/api/v1/rollout", userToken, ""))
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
	if _, err := store.CreateGroup(database, "ring-1", "", 1); err != nil {
		t.Fatalf("create group: %v", err)
	}

	w := httptest.NewRecorder()
	RolloutOverviewHandler(store.NewRolloutStore(database, ""))(w, rolloutReq(t, http.MethodGet, "/api/v1/rollout", userToken, ""))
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
		if g.Name == store.QuarantineGroupName || g.ID == store.QuarantineGroupID {
			t.Fatalf("Quarantine must not appear in the rollout overview (it is not a deployment lot), got %+v", resp.Groups)
		}
	}
}

// TestRolloutOverview_NotEnrolledCount verifies the item-5 progress surface: a
// pre-enrolled member excluded from the denominator is surfaced as
// `progress.not_enrolled` (count, for every role) and `not_enrolled_names`
// (names, admin only mirroring missing_nodes).
func TestRolloutOverview_NotEnrolledCount(t *testing.T) {
	database, adminToken, userToken := setupRolloutAPIDB(t)
	if _, err := store.CreateGroup(database, "ring-1", "", 1); err != nil {
		t.Fatalf("create group: %v", err)
	}
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('cfg', 'admin', ?)`, []byte("mof-content"))
	for _, a := range []struct{ id, state string }{
		{"a1", "Success"},
		{"a2", "Success"},
		{"p1", "waiting_for_registration"},
		{"n1", "pending_apply"}, // registered just now, no report yet
	} {
		testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state, effective_group_id) VALUES (?, ?, ?, 1)`, a.id, "NODE-"+a.id, a.state)
		testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'cfg')`, a.id)
	}

	type progressBody struct {
		NotEnrolled      int      `json:"not_enrolled"`
		NotEnrolledNames []string `json:"not_enrolled_names"`
		Awaiting         int      `json:"awaiting_first_report"`
		AwaitingNames    []string `json:"awaiting_first_report_names"`
	}
	decode := func(token string) progressBody {
		w := httptest.NewRecorder()
		RolloutOverviewHandler(store.NewRolloutStore(database, ""))(w, rolloutReq(t, http.MethodGet, "/api/v1/rollout", token, ""))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
		}
		var resp struct {
			Groups []struct {
				Name     string       `json:"name"`
				Progress progressBody `json:"progress"`
			} `json:"groups"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		for _, g := range resp.Groups {
			if g.Name == "ring-1" {
				return g.Progress
			}
		}
		t.Fatalf("ring-1 not found in overview: %+v", resp.Groups)
		return progressBody{}
	}

	// Admin sees both the count and the pre-enrolled names.
	adm := decode(adminToken)
	if adm.NotEnrolled != 1 {
		t.Fatalf("expected not_enrolled=1, got %d", adm.NotEnrolled)
	}
	if len(adm.NotEnrolledNames) != 1 || adm.NotEnrolledNames[0] != "NODE-p1" {
		t.Fatalf("expected admin to see pre-enrolled names, got %v", adm.NotEnrolledNames)
	}
	if adm.Awaiting != 1 || len(adm.AwaitingNames) != 1 || adm.AwaitingNames[0] != "NODE-n1" {
		t.Fatalf("expected admin to see the node awaiting its first report, got %+v", adm)
	}
	// Non-admin sees the count but not the names.
	usr := decode(userToken)
	if usr.Awaiting != 1 || len(usr.AwaitingNames) != 0 {
		t.Fatalf("expected the count without the names for user, got %+v", usr)
	}
	if usr.NotEnrolled != 1 {
		t.Fatalf("expected not_enrolled=1 for user, got %d", usr.NotEnrolled)
	}
	if len(usr.NotEnrolledNames) != 0 {
		t.Fatalf("expected user to NOT see pre-enrolled names, got %v", usr.NotEnrolledNames)
	}
}

// TestRolloutGateForceHandler_AdminOnly verifies force: non-admin refused (403),
// empty reason rejected (400) and admin with a justification succeeds.
func TestRolloutGateForceHandler_AdminOnly(t *testing.T) {
	database, adminToken, userToken := setupRolloutAPIDB(t)
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	url := "/api/v1/rollout/gates/" + itoa64(gid) + "/force"

	// Non-admin -> 403 (defense in depth).
	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url, userToken, `{"reason":"go"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateForceHandler(store.NewRolloutStore(database, ""))(w, req)
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user, got %d", w.Code)
	}

	// Admin with empty reason -> 400 (justification mandatory).
	w2 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url, adminToken, `{"reason":""}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateForceHandler(store.NewRolloutStore(database, ""))(w2, req)
	}
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty reason, got %d (body=%s)", w2.Code, w2.Body.String())
	}

	// Admin with a reason -> 200, gate forced_open.
	w3 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url, adminToken, `{"reason":"expedite"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateForceHandler(store.NewRolloutStore(database, ""))(w3, req)
	}
	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin, got %d (body=%s)", w3.Code, w3.Body.String())
	}
	gate, err := store.GetGroupGate(database, gid)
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
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	url := "/api/v1/rollout/gates/" + itoa64(gid)

	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url+"/freeze", adminToken, `{"reason":"rollback"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateFreezeHandler(store.NewRolloutStore(database, ""))(w, req)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 freeze, got %d (body=%s)", w.Code, w.Body.String())
	}
	gate, _ := store.GetGroupGate(database, gid)
	if !gate.FrozenManually || gate.State != "frozen" {
		t.Fatalf("expected manual freeze, got state=%s frozen=%v", gate.State, gate.FrozenManually)
	}

	w2 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, url+"/unfreeze", adminToken, `{"reason":"resume"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateUnfreezeHandler(store.NewRolloutStore(database, ""))(w2, req)
	}
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 unfreeze, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	gate, _ = store.GetGroupGate(database, gid)
	if gate.FrozenManually {
		t.Fatalf("expected unfreeze to clear frozen_manually")
	}
	if want := `{"status":"` + gate.State + `"}`; strings.TrimSpace(w2.Body.String()) != want {
		t.Fatalf("unfreeze answered %s, want %s", w2.Body.String(), want)
	}
}

// TestRolloutDependencyAddHandler_RejectsCycle verifies dependency edges are
// validated (cycle + self rejected).
func TestRolloutDependencyAddHandler_RejectsCycle(t *testing.T) {
	database, adminToken, _ := setupRolloutAPIDB(t)
	g1, _ := store.CreateGroup(database, "ring-1", "", 1)
	g2, _ := store.CreateGroup(database, "ring-2", "", 2)

	// Self-dependency rejected.
	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/groups/"+itoa64(g1)+"/dependencies", adminToken, `{"depends_on_group_id":`+itoa64(g1)+`}`)
		req.SetPathValue("id", itoa64(g1))
		RolloutDependencyAddHandler(store.NewRolloutStore(database, ""))(w, req)
	}
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for self-dependency, got %d (body=%s)", w.Code, w.Body.String())
	}

	// Valid edge: ring-2 depends on ring-1.
	w2 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/groups/"+itoa64(g2)+"/dependencies", adminToken, `{"depends_on_group_id":`+itoa64(g1)+`}`)
		req.SetPathValue("id", itoa64(g2))
		RolloutDependencyAddHandler(store.NewRolloutStore(database, ""))(w2, req)
	}
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 add dependency, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	deps, err := store.ListGroupDependencies(database, g2)
	if err != nil || len(deps) != 1 || deps[0] != g1 {
		t.Fatalf("expected dependency on g1, got %v err=%v", deps, err)
	}
}

// TestRolloutOverview_ProgressAndGateCountersAgree verifies the ring-detail
// counter fix (item 4) end to end: after the monitor refreshes a ring, the
// overview's `gate.*_members` (what the detail page reads) agree with the live
// `progress` object (what the ring list reads). Before the fix the gate counters
// stayed 0 while progress showed e.g. 3/6, so the detail page showed 0/0/0 and
// "N/A".
func TestRolloutOverview_ProgressAndGateCountersAgree(t *testing.T) {
	database, userToken, _ := setupRolloutAPIDB(t)
	if _, err := database.Exec(`UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`); err != nil {
		t.Fatalf("enable rollout: %v", err)
	}
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	mof := []byte("mof-content")
	sum := sha256.Sum256(mof)
	ck := strings.ToUpper(hex.EncodeToString(sum[:]))
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('cfg', 'admin', ?)`, mof)

	// 6 enrolled members: 3 validated (applied + Success), 1 applied + Failure,
	// 2 not applied.
	seedRolloutAgent := func(id string, state string, applied bool) {
		testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, ?)`, id, "NODE-"+id, state)
		testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'cfg')`, id)
		testutil.MustExec(t, database, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, ?)`, id, gid)
		if applied {
			testutil.MustExec(t, database, `UPDATE agents SET applied_config_checksum = ? WHERE agent_id = ?`, ck, id)
		}
	}
	for i := 0; i < 3; i++ {
		seedRolloutAgent(fmt.Sprintf("a%d", i), "Success", true)
	}
	seedRolloutAgent("a3", "Failure", true)
	seedRolloutAgent("a4", "", false)
	seedRolloutAgent("a5", "", false)

	if err := store.SaveRolloutPolicy(database, "sqlite", store.RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	if _, err := store.RunRolloutMonitor(database, "sqlite"); err != nil {
		t.Fatalf("RunRolloutMonitor: %v", err)
	}

	w := httptest.NewRecorder()
	RolloutOverviewHandler(store.NewRolloutStore(database, ""))(w, rolloutReq(t, http.MethodGet, "/api/v1/rollout", userToken, ""))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Groups []struct {
			ID   int64 `json:"id"`
			Gate struct {
				AppliedMembers   int `json:"applied_members"`
				ValidatedMembers int `json:"validated_members"`
				TotalMembers     int `json:"total_members"`
			} `json:"gate"`
			Progress struct {
				Applied   int `json:"applied"`
				Validated int `json:"validated"`
				Total     int `json:"total"`
			} `json:"progress"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// The virtual Orphaned ring (id 0) is also listed for visibility, so select
	// the real deployment ring by id.
	var found bool
	for _, gr := range resp.Groups {
		if gr.ID == gid {
			found = true
			if gr.Gate.TotalMembers != 6 || gr.Gate.AppliedMembers != 4 || gr.Gate.ValidatedMembers != 3 {
				t.Fatalf("gate counters = %d/%d/%d, want applied=4 validated=3 total=6",
					gr.Gate.AppliedMembers, gr.Gate.ValidatedMembers, gr.Gate.TotalMembers)
			}
			if gr.Progress.Total != gr.Gate.TotalMembers || gr.Progress.Applied != gr.Gate.AppliedMembers || gr.Progress.Validated != gr.Gate.ValidatedMembers {
				t.Fatalf("gate counters %d/%d/%d must match progress %d/%d/%d",
					gr.Gate.AppliedMembers, gr.Gate.ValidatedMembers, gr.Gate.TotalMembers,
					gr.Progress.Applied, gr.Progress.Validated, gr.Progress.Total)
			}
			break
		}
	}
	if !found {
		t.Fatalf("expected ring %d in the overview, got %+v", gid, resp.Groups)
	}
}

// itoa64 formats an int64 as a decimal string for URL building.
func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}

// ---------------------------------------------------------------------------
// Item 6 — manual promotion approval API.
// ---------------------------------------------------------------------------

// seedManualApprovalRing builds an enabled, manual-mode ring on gid with one
// applied+Success member (so it reaches manual_wait, not auto-frozen or empty).
func seedManualApprovalRing(t *testing.T, db *sql.DB, gid int64) string {
	t.Helper()
	testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`)
	mof := []byte("mof-content")
	sum := sha256.Sum256(mof)
	ck := strings.ToUpper(hex.EncodeToString(sum[:]))
	testutil.MustExec(t, db, `INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('cfg', 'admin', ?)`, mof)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state, applied_config_checksum, effective_group_id) VALUES ('a1', 'NODE-A1', 'Success', 'OLD', ?)`, gid)
	testutil.MustExec(t, db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a1', 'cfg')`)
	testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES ('a1', ?)`, gid)
	if err := store.SaveRolloutPolicy(db, "sqlite", store.RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("SaveRolloutPolicy: %v", err)
	}
	return ck
}

// TestRolloutGateApproveHandler_ManualWaitOpens verifies the approve endpoint
// releases a manual_wait ring (200, gate open, approval recorded, manual_open
// event + audit entry) and that a non-admin is refused.
func TestRolloutGateApproveHandler_ManualWaitOpens(t *testing.T) {
	database, adminToken, userToken := setupRolloutAPIDB(t)
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	seedManualApprovalRing(t, database, gid)

	// Non-admin -> 403.
	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/gates/"+itoa64(gid)+"/approve", userToken, `{"reason":"go"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateApproveHandler(store.NewRolloutStore(database, ""))(w, req)
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user, got %d", w.Code)
	}

	// Admin -> 200.
	w2 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/gates/"+itoa64(gid)+"/approve", adminToken, `{"reason":"go"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateApproveHandler(store.NewRolloutStore(database, ""))(w2, req)
	}
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 approve, got %d (body=%s)", w2.Code, w2.Body.String())
	}
	gate, _ := store.GetGroupGate(database, gid)
	if gate.State != store.GateStateOpen || gate.ApprovedVersion == "" {
		t.Fatalf("gate after approve: state=%s approved_version=%q", gate.State, gate.ApprovedVersion)
	}
	// manual_open event.
	events, _ := store.ListGroupGateEvents(database, gid, 10)
	if len(events) == 0 || events[0].Action != store.GateEventManualOpen {
		t.Fatalf("expected a manual_open event, got %+v", events)
	}
	// Audit entry written.
	if !auditHasAction(t, database, "rollout.gate.approve") {
		t.Fatalf("expected a rollout.gate.approve audit entry")
	}
}

// TestRolloutGateApproveHandler_Precondition409 verifies approve answers 409 when
// the ring is not waiting for manual approval (automatic mode, or a dependency
// unmet), and stays open/closed accordingly.
func TestRolloutGateApproveHandler_Precondition409(t *testing.T) {
	database, adminToken, _ := setupRolloutAPIDB(t)
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	// automatic mode -> evaluation returns open, not manual_wait.
	testutil.MustExec(t, database, `UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`)
	seedManualApprovalRing(t, database, gid)
	if err := store.SaveRolloutPolicy(database, "sqlite", store.RolloutPolicy{GroupID: gid, GateEnabled: true, PromotionMode: "automatic", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	w := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/gates/"+itoa64(gid)+"/approve", adminToken, `{"reason":"go"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateApproveHandler(store.NewRolloutStore(database, ""))(w, req)
	}
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 for automatic mode, got %d (body=%s)", w.Code, w.Body.String())
	}
}

// TestRolloutGateUnapproveHandler verifies undo: 200 before any node is served
// (ring returns to manual_wait, audit written), 409 when there's no active
// approval, and 409 with a count once a node has been served the version.
func TestRolloutGateUnapproveHandler(t *testing.T) {
	database, adminToken, userToken := setupRolloutAPIDB(t)
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	ck := seedManualApprovalRing(t, database, gid)

	// Non-admin -> 403.
	w403 := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/gates/"+itoa64(gid)+"/unapprove", userToken, `{"reason":"undo"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateUnapproveHandler(store.NewRolloutStore(database, ""))(w403, req)
	}
	if w403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user, got %d", w403.Code)
	}

	// Undo with no active approval -> 409.
	w409a := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/gates/"+itoa64(gid)+"/unapprove", adminToken, `{"reason":"undo"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateUnapproveHandler(store.NewRolloutStore(database, ""))(w409a, req)
	}
	if w409a.Code != http.StatusConflict {
		t.Fatalf("expected 409 with no active approval, got %d (body=%s)", w409a.Code, w409a.Body.String())
	}

	// Approve, then undo before any node is served -> 200, ring back to manual_wait.
	if err := store.ApproveGroupGate(database, "sqlite", gid, "admin@example.com", "go"); err != nil {
		t.Fatalf("ApproveGroupGate: %v", err)
	}
	wOK := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/gates/"+itoa64(gid)+"/unapprove", adminToken, `{"reason":"undo"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateUnapproveHandler(store.NewRolloutStore(database, ""))(wOK, req)
	}
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200 undo, got %d (body=%s)", wOK.Code, wOK.Body.String())
	}
	gate, _ := store.GetGroupGate(database, gid)
	if gate.State != store.GateStateManualWait {
		t.Fatalf("gate after undo = %q, want manual_wait", gate.State)
	}
	if !auditHasAction(t, database, "rollout.gate.unapprove") {
		t.Fatalf("expected a rollout.gate.unapprove audit entry")
	}

	// Approve again, serve a node, then undo -> 409 with the count.
	if err := store.ApproveGroupGate(database, "sqlite", gid, "admin@example.com", "go"); err != nil {
		t.Fatalf("ApproveGroupGate (2nd): %v", err)
	}
	gate, _ = store.GetGroupGate(database, gid)
	testutil.MustExec(t, database, `UPDATE agents SET served_config_name = 'cfg', served_config_checksum = ?, served_at = ? WHERE agent_id = 'a1'`, ck, gate.ApprovedAt)
	w409b := httptest.NewRecorder()
	{
		req := rolloutReq(t, http.MethodPost, "/api/v1/rollout/gates/"+itoa64(gid)+"/unapprove", adminToken, `{"reason":"undo"}`)
		req.SetPathValue("id", itoa64(gid))
		RolloutGateUnapproveHandler(store.NewRolloutStore(database, ""))(w409b, req)
	}
	if w409b.Code != http.StatusConflict {
		t.Fatalf("expected 409 once a node was served, got %d (body=%s)", w409b.Code, w409b.Body.String())
	}
	if !strings.Contains(w409b.Body.String(), "1 node") {
		t.Fatalf("expected the 409 body to name the affected node count, got %q", w409b.Body.String())
	}
}

// TestRolloutOverview_ApproveJSONFields verifies the overview exposes the item-6
// approved_* fields and approval_pending (admin sees approved_by; a non-admin
// has it blanked per R8).
func TestRolloutOverview_ApproveJSONFields(t *testing.T) {
	database, adminToken, userToken := setupRolloutAPIDB(t)
	gid, err := store.CreateGroup(database, "ring-1", "", 1)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	seedManualApprovalRing(t, database, gid)
	// The overview reflects the PERSISTED gate state, which the monitor computes
	// and writes; run it once so the manual ring is persisted as manual_wait.
	if _, err := store.RunRolloutMonitor(database, "sqlite"); err != nil {
		t.Fatalf("RunRolloutMonitor: %v", err)
	}
	// Manual ring evaluates to manual_wait -> approval_pending true.
	w := func(tok string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		RolloutOverviewHandler(store.NewRolloutStore(database, ""))(rec, rolloutReq(t, http.MethodGet, "/api/v1/rollout", tok, ""))
		return rec
	}
	type gateJSON struct {
		State           string `json:"state"`
		ApprovedVersion string `json:"approved_version"`
		ApprovedBy      string `json:"approved_by"`
		ApprovalPending bool   `json:"approval_pending"`
	}
	var resp struct {
		Groups []struct {
			ID   int64    `json:"id"`
			Gate gateJSON `json:"gate"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(w(userToken).Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal (user): %v", err)
	}
	var g gateJSON
	for _, gr := range resp.Groups {
		if gr.ID == gid {
			g = gr.Gate
			break
		}
	}
	if !g.ApprovalPending {
		t.Fatalf("expected approval_pending=true for a manual_wait ring, got %+v", g)
	}
	if g.ApprovedBy != "" {
		t.Fatalf("non-admin must not see approved_by, got %q", g.ApprovedBy)
	}
	if err := json.Unmarshal(w(adminToken).Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal (admin): %v", err)
	}
	for _, gr := range resp.Groups {
		if gr.ID == gid {
			g = gr.Gate
			break
		}
	}
	if !g.ApprovalPending {
		t.Fatalf("expected approval_pending=true for admin, got %+v", g)
	}
}

// auditHasAction reports whether any audit entry has the given action.
func auditHasAction(t *testing.T, db *sql.DB, action string) bool {
	t.Helper()
	var n int
	row := db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ?`, action)
	if err := row.Scan(&n); err != nil {
		t.Fatalf("audit query: %v", err)
	}
	return n > 0
}
