package dsc_test

import (
	"database/sql"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// A node in the trash that was pre-enrolled again registers with the agent_id that it kept
// (#138). It gets a clear refusal, or starts again when the setting allows it.

const trashedID = "dddddddd-0000-0000-0000-000000000138"

func TestTrashedNodePreEnrolledAgain(t *testing.T) {
	checkTrashedNode(t, testutil.SetupReregServerDB)
}

func TestMSSQL_TrashedNodePreEnrolledAgain(t *testing.T) {
	checkTrashedNode(t, testutil.SetupMSSQLReregServerDB)
}

func checkTrashedNode(t *testing.T, setup func(*testing.T) *sql.DB) {
	const waiting = `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-again', 'SRV01', 'waiting_for_registration')`
	for _, tc := range []struct {
		name     string
		on       bool
		mode     string // policy of the persistent nodes
		prepare  []string
		rename   string // name presented, instead of SRV01
		renewed  bool   // with another certificate
		code     int
		enrolled bool
	}{
		{name: "setting off", mode: "allow", prepare: []string{waiting}, code: 403},
		{name: "setting on", on: true, mode: "deny", prepare: []string{waiting}, code: 200, enrolled: true},
		{name: "case of the name", on: true, mode: "deny", prepare: []string{waiting}, rename: "srv01", code: 200, enrolled: true},
		{name: "another certificate, deny", on: true, mode: "deny", prepare: []string{waiting}, renewed: true, code: 403},
		{name: "another certificate, approval", on: true, mode: "approval", prepare: []string{waiting}, renewed: true, code: 403},
		{name: "another certificate, allow", on: true, mode: "allow", prepare: []string{waiting}, renewed: true, code: 200, enrolled: true},
		{name: "name of another pre-enrolment", on: true, mode: "allow", prepare: []string{strings.Replace(waiting, "SRV01", "SRV02", 1)}, rename: "SRV02", code: 403},
		{name: "another active node has the name", on: true, mode: "allow", prepare: []string{waiting, `INSERT INTO agents (agent_id, node_name) VALUES ('live', 'SRV01')`}, code: 403},
		{name: "no pre-enrolment", on: true, mode: "deny", code: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			driver := config.Current.Database.Driver
			config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
			t.Cleanup(func() {
				service.WaitForCompiles(5 * time.Second)
				<-store.RequestRolloutRefresh(db, driver)
			})
			testutil.MustExec(t, db, `UPDATE dsc_settings SET default_persistent = 1, reregistration_mode = ?, reenroll_trashed_nodes = ? WHERE id = 1`, tc.mode, tc.on)

			node := machine{t, db, testutil.GenDSCClientCert(t)}
			if code := node.register(trashedID, "SRV01"); code != http.StatusOK {
				t.Fatalf("first registration: %d", code)
			}
			service.WaitForCompiles(5 * time.Second)
			testutil.MustExec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, 'env', 'old')`, trashedID)
			testutil.MustExec(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = ?`, store.NowValue(driver), trashedID)
			for _, q := range tc.prepare {
				testutil.MustExec(t, db, q)
			}
			if len(tc.prepare) > 0 {
				testutil.MustExec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('TEMP-again', 'env', 'new')`)
			}

			name := "SRV01"
			if tc.rename != "" {
				name = tc.rename
			}
			if tc.renewed {
				node.cert = testutil.GenDSCClientCert(t)
			}
			// The LCM registers twice: once for the configurations, once for the reports.
			for _, step := range []string{"registration", "second registration"} {
				if code := node.register(trashedID, name); code != tc.code {
					t.Fatalf("%s: %d, want %d", step, code, tc.code)
				}
			}

			rows, wantRows := nodeRows(t, db), "trash:"+trashedID+"=old"
			switch {
			case tc.enrolled:
				wantRows = "live:" + trashedID + "=new"
			case len(tc.prepare) == 1:
				wantRows = "live:TEMP-again=new " + wantRows
			case len(tc.prepare) == 2:
				wantRows = "live:TEMP-again=new live:live= " + wantRows
			}
			if rows != wantRows {
				t.Errorf("nodes: %s, want %s", rows, wantRows)
			}
			if tc.code == http.StatusForbidden {
				var n int
				if err := db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'agent.reregistration' AND details LIKE '%outcome=trashed%'`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				var denied int
				if err := db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'agent.reregistration' AND details LIKE '%outcome=denied%'`).Scan(&denied); err != nil {
					t.Fatal(err)
				}
				if n+denied == 0 {
					t.Error("the refusal is not audited")
				}
			}
		})
	}
}

// nodeRows lists the nodes with their tag.
func nodeRows(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT CASE WHEN a.deleted_at IS NULL THEN 'live:' ELSE 'trash:' END, a.agent_id, COALESCE(t.tag_value, '') FROM agents a LEFT JOIN agent_tags t ON t.agent_id = a.agent_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var where, id, tag string
		if err := rows.Scan(&where, &id, &tag); err != nil {
			t.Fatal(err)
		}
		out = append(out, where+id+"="+tag)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}
