package store

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestDeploymentStatuses(t *testing.T) {
	db := setupRolloutDB(t)
	setRolloutMaster(t, db, true)
	rc3Exec(t, db, `UPDATE dsc_settings SET quarantine_enabled = 1 WHERE id = 1`)
	ck := seedConfig(t, db, "cfg", "v2")
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatal(err)
	}
	seedGroup(t, db, 1, "prod")
	rc3Exec(t, db, `INSERT INTO group_gate (group_id, state, blocking_reason) VALUES (1, 'closed', 'blocked by "rec"')`)
	now := time.Now().UTC()
	comm := func(id string, ago time.Duration) {
		rc3Exec(t, db, `UPDATE agents SET last_communication = ? WHERE agent_id = ?`, now.Add(-ago).Format("2006-01-02 15:04:05"), id)
	}
	report := func(id, status string) {
		rc3Exec(t, db, `INSERT INTO reports (agent_id, job_id, status, mof_applied) VALUES (?, ?, ?, 1)`, id, "j-"+id+status, status)
	}
	add := func(id, config, applied, state string) {
		rolloutSeedAgent(t, db, id, "node-"+id, config, applied, state)
		comm(id, time.Minute)
	}
	add("ok", "cfg", strings.ToLower(ck), "Success") // lower case on purpose
	report("ok", "Failure")
	report("ok", "Success")
	add("oldfail", "cfg", "OLD", "Failure") // counted twice by the former query
	report("oldfail", "Failure")
	add("gated", "cfg", "OLD", "Success")
	assignAgent(t, db, "gated", 1)
	add("silent", "cfg", "OLD", "Success")
	comm("silent", 6*time.Hour)
	add("served", "cfg", "OLD", "Success")
	rc3Exec(t, db, `UPDATE agents SET served_config_checksum = ? WHERE agent_id = 'served'`, ck)
	add("failed", "cfg", ck, "Failure")
	report("failed", "Failure")
	add("republished", "cfg", ck, "pending_apply") // counted nowhere by the former query
	add("drift", "cfg", ck, "Success")
	rc3Exec(t, db, `INSERT INTO drift_events (agent_id, config_checksum, resource_id, status) VALUES ('drift', ?, '[File]F', 'open')`, ck)
	add("maint", "cfg", "OLD", "Success")
	rc3Exec(t, db, `UPDATE agents SET maintenance = 1 WHERE agent_id = 'maint'`)
	add("quar", "cfg", "OLD", "Success")
	rc3Exec(t, db, `UPDATE agents SET quarantined = 1 WHERE agent_id = 'quar'`)
	add("pre", "cfg", "", "waiting_for_registration")
	add("none", "", "", "Success")
	add("trash", "cfg", ck, "Success")
	rc3Exec(t, db, `UPDATE agents SET deleted_at = '2026-01-01' WHERE agent_id = 'trash'`)

	got, err := DeploymentStatuses(db, now, DefaultSilentAfter)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"ok": {DeployUpToDate, ""}, "oldfail": {DeployPending, "Available"}, "gated": {DeployPending, `Gate closed: blocked by "rec"`},
		"silent": {DeployPending, "Silent node: no contact for 6 h"}, "served": {DeployPending, "Served"}, "failed": {DeployFailed, ""},
		"republished": {DeployUpToDate, ""}, "drift": {DeployDrift, ""}, "maint": {DeployMaintenance, ""}, "quar": {DeployQuarantined, ""},
		"pre": {DeployNotEnrolled, ""}, "none": {DeployUnknown, ""},
	}
	checkStatusOfEachNode(t, db, got)
	if len(got) != len(want) {
		t.Fatalf("%d nodes, want %d", len(got), len(want))
	}
	for id, w := range want {
		if g := got[id]; g.Status != w[0] || !strings.HasPrefix(g.Reason, w[1]) || (w[1] == "" && g.Reason != "") {
			t.Errorf("%s: %q (%q), want %q (%q)", id, g.Status, g.Reason, w[0], w[1])
		}
	}
	if got["oldfail"].LastReportStatus != "Failure" || got["ok"].LastReportStatus != "Success" {
		t.Errorf("last report: oldfail=%q ok=%q", got["oldfail"].LastReportStatus, got["ok"].LastReportStatus)
	}
}

// checkStatusOfEachNode verifies that DeploymentStatusOf gives the same as the status of
// the fleet, for each node.
func checkStatusOfEachNode(t *testing.T, db *sql.DB, fleet map[string]DeploymentInfo) {
	t.Helper()
	for id, want := range fleet {
		got, ok, err := DeploymentStatusOf(db, id, time.Now().UTC(), DefaultSilentAfter)
		if err != nil || !ok || got != want {
			t.Errorf("status of %s alone (ok=%v, err=%v):\n got %+v\nwant %+v", id, ok, err, got, want)
		}
	}
	for _, id := range []string{"trash", "nobody", ""} {
		if d, ok, err := DeploymentStatusOf(db, id, time.Now().UTC(), DefaultSilentAfter); ok || err != nil {
			t.Errorf("status of %q = %+v (err=%v), want none", id, d, err)
		}
	}
}

// The commit of an old version is found for one node as for the fleet.
func TestDeploymentStatusOfOldVersion(t *testing.T) {
	db := setupRolloutDB(t)
	rc3Exec(t, db, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, mof_sha256, source_commit) VALUES
		('cfg-20260101_000000.000', 'cfg', 'x', 'v1', 'AAA', 'commit1'), ('cfg', 'cfg', 'x', 'v2', 'BBB', 'commit2'), ('other', 'other', 'x', 'v3', 'AAA', 'commit3')`)
	rolloutSeedAgent(t, db, "late", "node-late", "CFG", "AAA", "Success")
	fleet, err := DeploymentStatuses(db, time.Now().UTC(), DefaultSilentAfter)
	if err != nil {
		t.Fatal(err)
	}
	if d := fleet["late"]; d.AppliedCommit != "commit1" || d.TargetCommit != "commit2" {
		t.Fatalf("fleet: %+v", d)
	}
	checkStatusOfEachNode(t, db, fleet)
}

func TestDeploymentStatusIndexes(t *testing.T) {
	db := setupRolloutDB(t)
	assertIndexSearch(t, db, `EXPLAIN QUERY PLAN SELECT MAX(id) FROM reports WHERE mof_applied = 1 AND agent_id = ? GROUP BY agent_id`, "idx_reports_agent_applied")
	assertIndexSearch(t, db, `EXPLAIN QUERY PLAN SELECT raw_json FROM reports WHERE agent_id = ? ORDER BY created_at DESC LIMIT 1`, "idx_reports_agent_created")

	rows, err := db.Query(`EXPLAIN QUERY PLAN SELECT name, original_name, mof_sha256, source_commit, upload_date FROM configuration_model ORDER BY +id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if !strings.Contains(strings.Join(plan, "\n"), "COVERING INDEX idx_cfgmodel_versions") {
		t.Errorf("the versions are not read from the index: %v", plan)
	}
}
