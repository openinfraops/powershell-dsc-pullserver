package api

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// A server without a node, or with all its nodes in the trash, has numbers too: they are 0.

func TestAgentStatsWithoutNodes(t *testing.T) { checkStatsWithoutNodes(t, testutil.SetupReregServerDB) }

func TestMSSQL_AgentStatsWithoutNodes(t *testing.T) {
	checkStatsWithoutNodes(t, testutil.SetupMSSQLReregServerDB)
}

func checkStatsWithoutNodes(t *testing.T, setup func(*testing.T) *sql.DB) {
	db := setup(t)
	check := func(what string) {
		t.Helper()
		w := httptest.NewRecorder()
		GetAgentsHandler(db)(w, httptest.NewRequest("GET", "/api/v1/agents?stats", nil))
		var stats map[string]int
		if err := json.Unmarshal(w.Body.Bytes(), &stats); w.Code != 200 || err != nil {
			t.Fatalf("%s: %d %s", what, w.Code, w.Body)
		}
		for _, key := range []string{"compliant", "failed", "pending_enroll", "pending_apply", "pending_config", "reboot_pending", "reboot_loop", "quarantined", "certs_expired", "certs_expiring"} {
			if n, ok := stats[key]; !ok || n != 0 {
				t.Errorf("%s: %s = %d, present = %t, want 0", what, key, n, ok)
			}
		}
	}
	testutil.MustExec(t, db, `DELETE FROM agents`)
	check("no node")
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state, deleted_at) VALUES ('trashed', 'trashed', 'failure', ?)`, time.Now().UTC())
	check("one node in the trash")
}
