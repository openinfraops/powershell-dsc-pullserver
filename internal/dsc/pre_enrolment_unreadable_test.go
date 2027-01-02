package dsc_test

import (
	"database/sql"
	"errors"
	"net/http"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

func TestRegistrationWithAnUnreadablePreEnrolment(t *testing.T) {
	checkUnreadablePreEnrolment(t, testutil.SetupReregServerDB)
}

func TestMSSQL_RegistrationWithAnUnreadablePreEnrolment(t *testing.T) {
	checkUnreadablePreEnrolment(t, testutil.SetupMSSQLReregServerDB)
}

// The database fails while the server looks for the pre-enrolment: nothing is stored, and the
// next registration gives the node its tags.
func checkUnreadablePreEnrolment(t *testing.T, setup func(*testing.T) *sql.DB) {
	const id = "eeeeeeee-0000-0000-0000-000000000005"
	for _, trashed := range []bool{false, true} {
		t.Run(map[bool]string{false: "new node", true: "node of the trash"}[trashed], func(t *testing.T) {
			db := setup(t)
			driver := config.Current.Database.Driver
			config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
			testutil.MustExec(t, db, `UPDATE dsc_settings SET reenroll_trashed_nodes = 1, reregistration_mode = 'allow' WHERE id = 1`)
			node := machine{t: t, db: db, cert: testutil.GenDSCClientCert(t)}
			if trashed {
				if code := node.register(id, "NEW01"); code != http.StatusOK {
					t.Fatalf("first registration: %d", code)
				}
				testutil.MustExec(t, db, `UPDATE agents SET deleted_at = ? WHERE agent_id = ?`, store.NowValue(driver), id)
			}
			testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-new', 'NEW01', 'waiting_for_registration')`)
			testutil.MustExec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('TEMP-new', 'env', 'prod')`)
			before := nodeRows(t, db)

			restore := dsc.SetFindPreEnrolment(func(*sql.DB, string) (string, error) { return "", errors.New("the database is locked") })
			code := node.register(id, "NEW01")
			restore()
			if code != http.StatusInternalServerError {
				t.Errorf("registration: %d, want 500", code)
			}
			if after := nodeRows(t, db); after != before {
				t.Errorf("nodes = %s, want %s", after, before)
			}
			if code := node.register(id, "NEW01"); code != http.StatusOK {
				t.Errorf("second registration: %d, want 200", code)
			}
			var tag string
			if err := db.QueryRow(`SELECT tag_value FROM agent_tags WHERE agent_id = ?`, id).Scan(&tag); err != nil || tag != "prod" {
				t.Errorf("tag of the node = %q (%v), want prod", tag, err)
			}
		})
	}
}
