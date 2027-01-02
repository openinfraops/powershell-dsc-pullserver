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

// A pre-enrolment can still wait with the name of an active node: an older version accepted it,
// or the node was restored from the trash. It is ignored: the policy of the node decides.

func TestPreEnrolmentDoesNotReplaceAnActiveNode(t *testing.T) {
	checkPreEnrolmentAndActiveNode(t, testutil.SetupReregServerDB)
}

func TestMSSQL_PreEnrolmentDoesNotReplaceAnActiveNode(t *testing.T) {
	checkPreEnrolmentAndActiveNode(t, testutil.SetupMSSQLReregServerDB)
}

func checkPreEnrolmentAndActiveNode(t *testing.T, setup func(*testing.T) *sql.DB) {
	const oldID, newID = "aaaaaaaa-0000-0000-0000-00000000000a", "bbbbbbbb-0000-0000-0000-00000000000b"
	for _, tc := range []struct {
		name, mode, enrolled, presented string
		trashed                         bool
		code                            int
		want                            string // nodes left, with their tag
	}{
		{"deny", "deny", "SRV01", "SRV01", false, 403, "live:TEMP-x=new live:" + oldID + "=old"},
		{"deny, other case", "deny", "srv01", "SRV01", false, 403, "live:TEMP-x=new live:" + oldID + "=old"},
		// 200, but the node waits for the administrator and nothing changes.
		{"approval", "approval", "SRV01", "SRV01", false, 200, "live:TEMP-x=new live:" + oldID + "=old"},
		{"allow: the node comes back with its own tags", "allow", "SRV01", "SRV01", false, 200, "live:TEMP-x=new live:" + newID + "=old"},
		{"old node in the trash", "deny", "SRV01", "SRV01", true, 200, "live:" + newID + "=new trash:" + oldID + "=old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			driver := config.Current.Database.Driver
			config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
			t.Cleanup(func() {
				service.WaitForCompiles(5 * time.Second)
				<-store.RequestRolloutRefresh(db, driver)
			})
			testutil.MustExec(t, db, `UPDATE dsc_settings SET default_persistent = 1, reregistration_mode = ? WHERE id = 1`, tc.mode)
			if code := (machine{t, db, testutil.GenDSCClientCert(t)}).register(oldID, "SRV01"); code != http.StatusOK {
				t.Fatalf("first registration: %d", code)
			}
			service.WaitForCompiles(5 * time.Second)
			testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-x', ?, 'waiting_for_registration')`, tc.enrolled)
			testutil.MustExec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, 'env', 'old'), ('TEMP-x', 'env', 'new')`, oldID)
			if tc.trashed {
				testutil.MustExec(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = ?`, store.NowValue(driver), oldID)
			}
			if code := (machine{t, db, testutil.GenDSCClientCert(t)}).register(newID, tc.presented); code != tc.code {
				t.Errorf("registration: %d, want %d", code, tc.code)
			}
			if got := nodeRows(t, db); got != tc.want {
				t.Errorf("nodes: %s, want %s", got, tc.want)
			}
		})
	}
}
