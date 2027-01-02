package dsc_test

import (
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// A new node is placed in its ring when it registers, also while deployment by group is off:
// the monitor does not run then (#42).

func TestNewNodeIsPlacedInItsRing(t *testing.T) {
	checkNewNodeRing(t, testutil.SetupReregServerDB)
}

func TestMSSQL_NewNodeIsPlacedInItsRing(t *testing.T) {
	checkNewNodeRing(t, testutil.SetupMSSQLReregServerDB)
}

func checkNewNodeRing(t *testing.T, setup func(*testing.T) *sql.DB) {
	const nodeID = "aaaaaaaa-0000-0000-0000-00000000000a"
	for _, tc := range []struct {
		name             string
		enabled          int
		tag              string // tag of its pre-enrolment, "" = not pre-enrolled
		ring, quarantine bool
	}{
		{"switch off, tag of a ring", 0, "rec", true, false},
		{"switch on, tag of a ring", 1, "rec", true, false},
		{"switch off, tag without a ring", 0, "other", false, false},
		{"switch off, no tag", 0, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			driver := config.Current.Database.Driver
			config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
			t.Cleanup(func() {
				service.WaitForCompiles(5 * time.Second)
				<-store.RequestRolloutRefresh(db, driver)
			})
			testutil.MustExec(t, db, `UPDATE dsc_settings SET default_persistent = 1, quarantine_enabled = 1, group_deployment_enabled = ? WHERE id = 1`, tc.enabled)
			ring, err := store.CreateGroup(db, "rec", "", 1)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.CreateGroupRule(db, ring, "tag", "", "env", "rec", 1, true); err != nil {
				t.Fatal(err)
			}
			if tc.tag != "" {
				testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-x', 'SRV01', 'waiting_for_registration')`)
				testutil.MustExec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('TEMP-x', 'env', ?)`, tc.tag)
			}
			if code := (machine{t, db, testutil.GenDSCClientCert(t)}).register(nodeID, "SRV01"); code != http.StatusOK {
				t.Fatalf("registration: %d", code)
			}
			var got sql.NullInt64
			var quarantined sql.NullBool
			if err := db.QueryRow(`SELECT effective_group_id, quarantined FROM agents WHERE agent_id = ?`, nodeID).Scan(&got, &quarantined); err != nil {
				t.Fatal(err)
			}
			if got.Valid != tc.ring || (tc.ring && got.Int64 != ring) {
				t.Errorf("ring %v, want a ring: %v (%d)", got, tc.ring, ring)
			}
			if quarantined.Bool != tc.quarantine {
				t.Errorf("quarantined: %v, want %v", quarantined.Bool, tc.quarantine)
			}
		})
	}
}
