package dsc

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// applyStateDB builds a full-production-schema SQLite DB (via the migration
// runner) and injects it as the shared DB with client-certificate validation
// disabled, so the CertToNode binding does not gate the report. The driver is
// fixed to sqlite because SetAgentAppliedConfigTx (and the CSVs elsewhere) read
// config.Current.Database.Driver.
func applyStateDB(t *testing.T) *sql.DB {
	t.Helper()
	database := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, database, false)
	config.Current.Database.Driver = "sqlite"
	return database
}

// seedApplyConfig writes a configuration_model row (replacing any prior row of
// the same name, so the "current" MOF is always the latest content) and returns
// its uppercase sha256 checksum.
func seedApplyConfig(t *testing.T, db *sql.DB, name, content string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	checksum := strings.ToUpper(hex.EncodeToString(sum[:]))
	if _, err := db.Exec(`DELETE FROM configuration_model WHERE name = ?`, name); err != nil {
		t.Fatalf("clear config %s: %v", name, err)
	}
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES (?, 'test', ?)`, name, []byte(content)); err != nil {
		t.Fatalf("seed config %s: %v", name, err)
	}
	return checksum
}

// seedApplyAgent inserts an enrolled node, links it to a configuration, and
// records the configuration it reports as currently applied.
func seedApplyAgent(t *testing.T, db *sql.DB, agentID, nodeName, configName, appliedChecksum string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES (?, ?, 'Success')`, agentID, nodeName); err != nil {
		t.Fatalf("seed agent %s: %v", agentID, err)
	}
	if configName != "" {
		if _, err := db.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, configName); err != nil {
			t.Fatalf("seed link %s: %v", agentID, err)
		}
	}
	if appliedChecksum != "" {
		if _, err := db.Exec(`UPDATE agents SET applied_config_checksum = ? WHERE agent_id = ?`, appliedChecksum, agentID); err != nil {
			t.Fatalf("seed applied %s: %v", agentID, err)
		}
	}
}

// setGroupDeploymentEnabled toggles the rollout master switch in dsc_settings.
func setGroupDeploymentEnabled(t *testing.T, db *sql.DB, on bool) {
	t.Helper()
	v := 0
	if on {
		v = 1
	}
	if _, err := db.Exec(`UPDATE dsc_settings SET group_deployment_enabled = ? WHERE id = 1`, v); err != nil {
		t.Fatalf("set group_deployment_enabled=%d: %v", v, err)
	}
}

// groupDeploymentEnabled reads the rollout master switch.
func groupDeploymentEnabled(t *testing.T, db *sql.DB) bool {
	t.Helper()
	var v int
	if err := db.QueryRow(`SELECT group_deployment_enabled FROM dsc_settings WHERE id = 1`).Scan(&v); err != nil {
		t.Fatalf("read group_deployment_enabled: %v", err)
	}
	return v == 1
}

// sendReportWithChecksum builds a DSC SendReport request carrying MOF metadata
// (so mofApplied=1) and the given CurrentChecksum in StatusData.
func sendReportWithChecksum(agentID, jobID, status, checksum string) *http.Request {
	body := `{"JobId":"` + jobID + `","Status":"` + status + `","ReportFormatVersion":"2.0","RebootRequested":false,"StatusData":["{\"MetaData\":{\"Version\":\"1.0\"},\"CurrentChecksum\":\"` + checksum + `\"}"]}`
	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/SendReport",
		strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	return req
}

// readApplyStateRow reads the per-node deployment state, the last report state
// and the recorded applied checksum.
func readApplyStateRow(t *testing.T, db *sql.DB, agentID string) (applyState, lastState, appliedChecksum string) {
	t.Helper()
	if err := db.QueryRow(`SELECT config_apply_state, COALESCE(state,''), COALESCE(applied_config_checksum,'') FROM agents WHERE agent_id = ?`, agentID).
		Scan(&applyState, &lastState, &appliedChecksum); err != nil {
		t.Fatalf("read apply-state row for %s: %v", agentID, err)
	}
	return applyState, lastState, appliedChecksum
}

// TestSendReport_ConfigApplyState_MaintainerScenario is spec §1.4 test 1 (the
// maintainer's scenario) exercised through the real SendReport flow, with the
// rollout master switch BOTH off and on: a node whose target configuration
// advanced to v2 but which keeps reporting its OLD v1 MOF with Success must
// stay config_apply_state=pending (never promoted to applied), while
// state=Success. It also covers §1.4 tests 2, 3 and 4 against the same node.
func TestSendReport_ConfigApplyState_MaintainerScenario(t *testing.T) {
	for _, rollout := range []bool{false, true} {
		t.Run(fmt.Sprintf("rollout=%v", rollout), func(t *testing.T) {
			database := applyStateDB(t)
			setGroupDeploymentEnabled(t, database, rollout)
			if groupDeploymentEnabled(t, database) != rollout {
				t.Fatalf("rollout master switch not set: rollout=%v", rollout)
			}

			ck1 := seedApplyConfig(t, database, "cfg", "v1-MOF")
			ck2 := seedApplyConfig(t, database, "cfg", "v2-MOF")
			const agent = "aaaaaaaa-1111-2222-3333-444444444444"

			// Node on v1: applied v1, last report OK, target currently v1.
			seedApplyAgent(t, database, agent, "NODE", "cfg", ck1)
			if _, err := database.Exec(`UPDATE agents SET config_apply_state = 'applied', applied_config_checksum = ? WHERE agent_id = ?`, ck1, agent); err != nil {
				t.Fatalf("mark applied v1: %v", err)
			}

			// --- Test 1: publish v2 -------------------------------------------------
			// The target is now v2 (ck2). Node keeps reporting v1 with Success for
			// several cycles: config_apply_state must stay pending, state=Success,
			// applied_config_checksum=v1.
			for i := 0; i < 5; i++ {
				rec := httptest.NewRecorder()
				SendReportHandler(database)(rec, sendReportWithChecksum(agent, fmt.Sprintf("job-%d", 100+i), "Success", ck1))
				if rec.Code != http.StatusOK {
					t.Fatalf("cycle %d: status = %d (body: %s)", i, rec.Code, rec.Body.String())
				}
				applyState, lastState, appliedCK := readApplyStateRow(t, database, agent)
				if applyState != store.ConfigApplyStatePending {
					t.Fatalf("cycle %d: old-MOF success must keep pending, got %q", i, applyState)
				}
				if lastState != "Success" {
					t.Fatalf("cycle %d: state = %q, want Success", i, lastState)
				}
				if appliedCK != ck1 {
					t.Fatalf("cycle %d: applied_config_checksum = %q, want v1 (%q)", i, appliedCK, ck1)
				}
			}

			// --- Test 2: node reports the v2 target with Success -> applied --------
			rec := httptest.NewRecorder()
			SendReportHandler(database)(rec, sendReportWithChecksum(agent, "job-200", "Success", ck2))
			if rec.Code != http.StatusOK {
				t.Fatalf("report v2 success: status = %d (body: %s)", rec.Code, rec.Body.String())
			}
			applyState, lastState, appliedCK := readApplyStateRow(t, database, agent)
			if applyState != store.ConfigApplyStateApplied || lastState != "Success" || appliedCK != ck2 {
				t.Fatalf("after v2 success: state=%q last=%q appliedCK=%q, want applied/Success/v2", applyState, lastState, appliedCK)
			}

			// --- Test 3: v2 with Failure -> failed, then Success -> applied --------
			rec = httptest.NewRecorder()
			SendReportHandler(database)(rec, sendReportWithChecksum(agent, "job-300", "Failure", ck2))
			if rec.Code != http.StatusOK {
				t.Fatalf("report v2 failure: status = %d (body: %s)", rec.Code, rec.Body.String())
			}
			applyState, lastState, _ = readApplyStateRow(t, database, agent)
			if applyState != store.ConfigApplyStateFailed || lastState != "Failure" {
				t.Fatalf("after v2 failure: state=%q last=%q, want failed/Failure", applyState, lastState)
			}
			rec = httptest.NewRecorder()
			SendReportHandler(database)(rec, sendReportWithChecksum(agent, "job-301", "Success", ck2))
			if rec.Code != http.StatusOK {
				t.Fatalf("report v2 success-2: status = %d (body: %s)", rec.Code, rec.Body.String())
			}
			applyState, lastState, _ = readApplyStateRow(t, database, agent)
			if applyState != store.ConfigApplyStateApplied || lastState != "Success" {
				t.Fatalf("after v2 success-2: state=%q last=%q, want applied/Success", applyState, lastState)
			}
		})
	}
}

// TestUpsertAgent_ConfigApplyStateTransition covers spec §1.4 test 7: a
// pre-enrolled node is inserted with config_apply_state='unknown' (the column
// default, its only value until it actually enrols), and once it registers as a
// new node it is created with config_apply_state='pending'.
func TestUpsertAgent_ConfigApplyStateTransition(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	oldConfig := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "sqlite"}}
	t.Cleanup(func() { config.Current = oldConfig })

	const agentId = "aaaaaaaa-1111-2222-3333-444444444444"

	// Pre-enrolment: the TEMP-identity agent is inserted with state
	// waiting_for_registration and no config_apply_state column -> 'unknown'.
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, last_communication, state) VALUES (?, ?, ?, ?)`,
		"TEMP-node", "NODE", "0000-00-01 00:00:00", "waiting_for_registration")
	if got := readApplyStateRowValue(t, database, "TEMP-node"); got != store.ConfigApplyStateUnknown {
		t.Fatalf("pre-enrolled node config_apply_state = %q, want unknown", got)
	}

	// Registration of a new node -> config_apply_state='pending'.
	if err := upsertAgent(database, "sqlite", agentId, "NODE", "1.0", "initial", "THUMB", "subject", "issuer", "2026-01-01", "2031-01-01", "PUB", "RSA", true, true); err != nil {
		t.Fatalf("upsertAgent new: %v", err)
	}
	if got := readApplyStateRowValue(t, database, agentId); got != store.ConfigApplyStatePending {
		t.Fatalf("registered node config_apply_state = %q, want pending", got)
	}
}

// readApplyStateRowValue reads only agents.config_apply_state.
func readApplyStateRowValue(t *testing.T, db *sql.DB, agentID string) string {
	t.Helper()
	var s string
	if err := db.QueryRow(`SELECT config_apply_state FROM agents WHERE agent_id = ?`, agentID).Scan(&s); err != nil {
		t.Fatalf("read config_apply_state for %s: %v", agentID, err)
	}
	return s
}

// TestSendReport_ConfigApplyState_RepublishOnApplied covers spec §1.4 test 5: a
// node that is `applied` on v2 must return to `pending` as soon as a new target
// (v3) is published, and reporting the old v2 MOF with Success keeps it pending.
func TestSendReport_ConfigApplyState_RepublishOnApplied(t *testing.T) {
	database := applyStateDB(t)

	ck1 := seedApplyConfig(t, database, "cfg", "v1-MOF")
	ck2 := seedApplyConfig(t, database, "cfg", "v2-MOF")
	const agent = "bbbbbbbb-1111-2222-3333-444444444444"

	seedApplyAgent(t, database, agent, "NODE", "cfg", ck1)
	if _, err := database.Exec(`UPDATE agents SET config_apply_state = 'applied', applied_config_checksum = ? WHERE agent_id = ?`, ck2, agent); err != nil {
		t.Fatalf("mark applied v2: %v", err)
	}

	// Publish v3: simulate the publish paths (which set config_apply_state to
	// 'pending' for the linked nodes alongside state='pending_apply').
	ck3 := seedApplyConfig(t, database, "cfg", "v3-MOF")
	if _, err := database.Exec(`UPDATE agents SET config_apply_state = 'pending', config_apply_checked_at = COALESCE(config_apply_checked_at, ?), state = 'pending_apply' WHERE agent_id = ?`, "2026-01-01 00:00:00", agent); err != nil {
		t.Fatalf("mark pending after publish: %v", err)
	}

	// Node still on v2, keeps reporting v2 with Success: stays pending, and the
	// recorded applied checksum is still v2 (the new target v3 is not applied).
	rec := httptest.NewRecorder()
	SendReportHandler(database)(rec, sendReportWithChecksum(agent, "job-400", "Success", ck2))
	if rec.Code != http.StatusOK {
		t.Fatalf("report v2 success after re-publish: status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	applyState, lastState, appliedCK := readApplyStateRow(t, database, agent)
	if applyState != store.ConfigApplyStatePending {
		t.Fatalf("node applied on v2 must return to pending after v3 publish, got %q", applyState)
	}
	if lastState != "Success" || appliedCK != ck2 {
		t.Fatalf("state=%q appliedCK=%q, want Success/v2", lastState, appliedCK)
	}

	// Reporting the new target (v3) with Success -> applied.
	rec = httptest.NewRecorder()
	SendReportHandler(database)(rec, sendReportWithChecksum(agent, "job-401", "Success", ck3))
	if rec.Code != http.StatusOK {
		t.Fatalf("report v3 success: status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	applyState, lastState, appliedCK = readApplyStateRow(t, database, agent)
	if applyState != store.ConfigApplyStateApplied || lastState != "Success" || appliedCK != ck3 {
		t.Fatalf("after v3 success: state=%q last=%q appliedCK=%q, want applied/Success/v3", applyState, lastState, appliedCK)
	}
}
