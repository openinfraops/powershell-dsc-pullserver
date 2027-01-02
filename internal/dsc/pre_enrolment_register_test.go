package dsc_test

import (
	"database/sql"
	"errors"
	"net/http"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The certificate of a pre-enrolled node is known when it registers. A MOF compiled before
// has no credentials: it must be compiled again (#137).

func TestPreEnrolledNodeCompilesForItsCertificate(t *testing.T) {
	checkPreEnrolledNode(t, testutil.SetupReregServerDB)
}

func TestMSSQL_PreEnrolledNodeCompilesForItsCertificate(t *testing.T) {
	checkPreEnrolledNode(t, testutil.SetupMSSQLReregServerDB)
}

func checkPreEnrolledNode(t *testing.T, setup func(*testing.T) *sql.DB) {
	t.Helper()
	const id = "dddddddd-0000-0000-0000-000000000004"
	for _, tc := range []struct {
		name           string
		compiledBefore bool
		repository     bool
		err            error
		compilations   int
		marked         int
	}{
		{"compiled before", true, true, nil, 1, 0},
		{"never compiled", false, true, nil, 1, 0},
		{"no repository", true, false, nil, 0, 1},
		{"compilation that fails", true, true, errors.New("the script failed"), 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
			c := &compilations{err: tc.err}
			t.Cleanup(dsc.SetCertificateCompiler(c.compile))
			if tc.repository {
				// Compilation on registration stays off: it is about new nodes.
				if err := store.SaveConfigurationRepoSettings(db, config.Current.Database.Driver, store.ConfigurationRepoSettings{URL: "https://git.example.test/r.git", Directory: "repo", CompilerScript: "c.ps1", SyncIntervalMins: 60}); err != nil {
					t.Fatal(err)
				}
			}
			testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-new', 'NEW01', 'waiting_for_registration')`)
			if tc.compiledBefore {
				if _, err := store.ImportCompiledConfigurationsAndAssign(db, []service.CompiledConfiguration{{Name: "new01", Data: []byte("no credentials")}}, map[string]string{"new01": "TEMP-new"}); err != nil {
					t.Fatalf("compilation before the registration: %v", err)
				}
			}

			node := machine{t: t, db: db, cert: testutil.GenDSCClientCert(t)}
			if code := node.register(id, "NEW01"); code != http.StatusOK {
				t.Fatalf("registration: %d", code)
			}
			c.want(t, "registration", tc.compilations)
			var marked int
			if err := db.QueryRow(`SELECT CAST(needs_recompile AS INT) FROM agents WHERE agent_id = ?`, id).Scan(&marked); err != nil {
				t.Fatal(err)
			}
			if marked != tc.marked {
				t.Errorf("needs_recompile = %d, want %d", marked, tc.marked)
			}

			// The same certificate again: nothing more to compile.
			if code := node.register(id, "NEW01"); code != http.StatusOK {
				t.Fatalf("second registration: %d", code)
			}
			if tc.marked == 0 {
				c.want(t, "second registration", tc.compilations)
			}
		})
	}
}

// A pre-enrolment can register while it is being compiled. That compilation knows no
// certificate: it must not publish its MOF once the node is there.
func TestLateCompilationOfAPreEnrolment(t *testing.T) {
	checkLateCompilation(t, testutil.SetupReregServerDB(t))
}

func TestMSSQL_LateCompilationOfAPreEnrolment(t *testing.T) {
	checkLateCompilation(t, testutil.SetupMSSQLReregServerDB(t))
}

func checkLateCompilation(t *testing.T, db *sql.DB) {
	t.Helper()
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('n1', 'NEW01')`) // TEMP-new is gone
	_, err := store.ImportCompiledConfigurationsAndAssign(db, []service.CompiledConfiguration{{Name: "new01", Data: []byte("no credentials")}}, map[string]string{"new01": "TEMP-new"})
	if err == nil {
		t.Error("the late compilation was imported")
	}
	var published int
	if err := db.QueryRow(`SELECT COUNT(*) FROM configuration_model`).Scan(&published); err != nil {
		t.Fatal(err)
	}
	if published != 0 {
		t.Errorf("%d MOF published, want none", published)
	}
}
