package store

import (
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
