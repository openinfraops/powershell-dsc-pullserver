package dsc_test

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// A new certificate encrypts a version again, it does not publish one (#118). While the
// ring is closed, the node gets the version that it runs, never the target.

const (
	renewedID = "aaaaaaaa-0000-0000-0000-000000000118"
	otherID   = "bbbbbbbb-0000-0000-0000-000000000118"
)

// secretMof is a MOF with a credential, encrypted for a certificate.
func secretMof(content, certificate string) string {
	return fmt.Sprintf("%s\nPassword = \"-----BEGIN CMS-----\\n%s\\n-----END CMS-----\";\n", content, certificate)
}

// renewalLab is a ring with two nodes. Both run v1 (commit c1) and v2 (commit c2) waits for
// an approval.
type renewalLab struct {
	t              *testing.T
	db             *sql.DB
	driver         string
	ring           int64
	renewed, other machine
	compiled       map[string]string // MOF of the renewed node, by commit
}

func newRenewalLab(t *testing.T, setup func(*testing.T) *sql.DB) *renewalLab {
	t.Helper()
	db := setup(t)
	l := &renewalLab{t: t, db: db, driver: config.Current.Database.Driver, compiled: map[string]string{"c1": secretMof("v1", "new"), "c2": secretMof("v2", "new")}}
	config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
	l.renewed = machine{t, db, testutil.GenDSCClientCert(t)}
	l.other = machine{t, db, testutil.GenDSCClientCert(t)}
	for id, m := range map[string]machine{renewedID: l.renewed, otherID: l.other} {
		if code := m.register(id, nodeOf(id)); code != http.StatusOK {
			t.Fatalf("registration of %s: %d", id, code)
		}
	}
	service.WaitForCompiles(5 * time.Second)
	if err := store.SaveConfigurationRepoSettings(db, l.driver, store.ConfigurationRepoSettings{URL: "https://git.example.test/r.git", Directory: "repo", CompilerScript: "c.ps1", SyncIntervalMins: 60}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dsc.SetRepositoryCompiler(func(commit string) []service.CompiledConfiguration {
		return []service.CompiledConfiguration{{Name: nodeOf(renewedID), Data: []byte(l.compiled[commit]), Commit: commit}}
	}))
	t.Cleanup(func() {
		service.WaitForCompiles(5 * time.Second)
		<-store.RequestRolloutRefresh(db, l.driver)
	})

	testutil.MustExec(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 1, certificate_rotation_enabled = 1 WHERE id = 1`)
	testutil.MustExec(t, db, `INSERT INTO deployment_groups (name, position) VALUES ('prod', 1)`)
	if err := db.QueryRow(`SELECT id FROM deployment_groups WHERE name = 'prod'`).Scan(&l.ring); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveRolloutPolicy(db, l.driver, store.RolloutPolicy{GroupID: l.ring, GateEnabled: true, PromotionMode: "manual", PromotionPercent: 100, FailureTolerancePct: 10}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{renewedID, otherID} {
		testutil.MustExec(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, ?)`, id, l.ring)
	}
	l.publish("v1", "c1")
	l.runs(renewedID, secretMof("v1", "old"))
	l.runs(otherID, secretMof("v1", "old"))
	l.publish("v2", "c2")
	l.wantState(store.GateStateManualWait)
	return l
}

func nodeOf(id string) string {
	if id == renewedID {
		return "srv01"
	}
	return "srv02"
}

// publish imports a version for both nodes, as a complete synchronisation does.
func (l *renewalLab) publish(content, commit string) {
	l.t.Helper()
	mof := []byte(secretMof(content, "old"))
	if _, err := store.ImportCompiledConfigurationsAndAssign(l.db, []service.CompiledConfiguration{{Name: "srv01", Data: mof, Commit: commit}, {Name: "srv02", Data: mof, Commit: commit}}, map[string]string{"srv01": renewedID, "srv02": otherID}); err != nil {
		l.t.Fatal(err)
	}
	if err := (store.ImportedCommitMarker{DB: l.db}).Set(commit); err != nil {
		l.t.Fatal(err)
	}
}

// runs records that a node reported a success with a MOF.
func (l *renewalLab) runs(id, mof string) {
	l.t.Helper()
	testutil.MustExec(l.t, l.db, `UPDATE agents SET state = 'Success', has_error_last_report = 0, applied_config_checksum = ? WHERE agent_id = ?`, store.MofSHA256([]byte(mof)), id)
}

func (l *renewalLab) state() string {
	l.t.Helper()
	if _, err := store.RunRolloutMonitor(l.db, l.driver); err != nil {
		l.t.Fatal(err)
	}
	gate, err := store.GetGroupGate(l.db, l.ring)
	if err != nil {
		l.t.Fatal(err)
	}
	return gate.State
}

func (l *renewalLab) wantState(want string) {
	l.t.Helper()
	if got := l.state(); got != want {
		l.t.Fatalf("ring %s, want %s", got, want)
	}
}

// renew gives a new certificate to the node, which then contacts the server with it.
func (l *renewalLab) renew() {
	l.t.Helper()
	next := machine{l.t, l.db, testutil.GenDSCClientCert(l.t)}
	if code := l.renewed.rotate(renewedID, next); code != http.StatusCreated {
		l.t.Fatalf("rotation: %d", code)
	}
	l.renewed = next
	l.ask(l.renewed, renewedID, "")
	service.WaitForCompiles(5 * time.Second)
}

// ask sends GetDscAction with the MOF that the node has, and returns the status.
func (l *renewalLab) ask(m machine, id, mof string) string {
	l.t.Helper()
	body := fmt.Sprintf(`{"ClientStatus":[{"Checksum":%q,"ConfigurationName":%q,"ChecksumAlgorithm":"SHA-256"}]}`, store.MofSHA256([]byte(mof)), nodeOf(id))
	rec := m.do(http.MethodPost, id, "", body, func(w http.ResponseWriter, r *http.Request) {
		dsc.GetDscActionNodeHandlerWithId(store.NewNodeStore(l.db, l.driver), w, r, id)
	})
	if rec.Code != http.StatusOK {
		return fmt.Sprint(rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"NodeStatus":"GetConfiguration"`) {
		return "GetConfiguration"
	}
	return "OK"
}

// wantVersion checks what a node gets. have is the MOF that it has now.
func (l *renewalLab) wantVersion(step string, m machine, id, have, want string) {
	l.t.Helper()
	action, code := "GetConfiguration", http.StatusOK
	if want == "" {
		action, code = "OK", http.StatusForbidden
	}
	if got := l.ask(m, id, have); got != action {
		l.t.Errorf("%s: GetDscAction = %s, want %s", step, got, action)
	}
	rec := m.do(http.MethodGet, id, nodeOf(id), "", func(w http.ResponseWriter, r *http.Request) {
		dsc.ConfigurationContentHandler(store.NewNodeStore(l.db, l.driver), w, r)
	})
	if rec.Code != code {
		l.t.Errorf("%s: download = %d, want %d", step, rec.Code, code)
	} else if want != "" && rec.Body.String() != want {
		l.t.Errorf("%s: downloaded %q, want %q", step, rec.Body.String(), want)
	}
}

func TestRenewedCertificate(t *testing.T) { checkRenewedCertificate(t, testutil.SetupReregServerDB) }

func TestMSSQL_RenewedCertificate(t *testing.T) {
	checkRenewedCertificate(t, testutil.SetupMSSQLReregServerDB)
}

func checkRenewedCertificate(t *testing.T, setup func(*testing.T) *sql.DB) {
	v1old, v1new, v2old, v2new := secretMof("v1", "old"), secretMof("v1", "new"), secretMof("v2", "old"), secretMof("v2", "new")
	audited := func(l *renewalLab) (n int) {
		if err := l.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'configuration.download_held'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	for _, tc := range []struct {
		name, state string
		close       func(l *renewalLab)
	}{
		{"ring that waits for an approval", store.GateStateManualWait, func(*renewalLab) {}},
		{"frozen ring", store.GateStateFrozen, func(l *renewalLab) {
			if err := store.FreezeGroupGate(l.db, l.driver, l.ring, "admin", "stop"); err != nil {
				t.Fatal(err)
			}
		}},
		{"paused ring", store.GateStateOpen, func(l *renewalLab) {
			if err := store.ApproveGroupGate(l.db, l.driver, l.ring, "admin", "go"); err != nil {
				t.Fatal(err)
			}
			testutil.MustExec(t, l.db, `UPDATE dsc_settings SET group_deployment_paused = 1 WHERE id = 1`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newRenewalLab(t, setup)
			tc.close(l)
			l.wantVersion("before", l.renewed, renewedID, v1old, "")
			before := l.state()
			l.renew()
			// The cleanup of the old versions keeps it.
			if _, err := store.PruneOldConfigurationVersions(l.db, 1); err != nil {
				t.Fatal(err)
			}
			l.wantVersion("renewed node", l.renewed, renewedID, v1old, v1new)
			l.wantVersion("other node", l.other, otherID, v1old, "")
			if after := l.state(); after != before {
				t.Errorf("the ring went from %s to %s", before, after)
			}
			if n := audited(l); n != 1 {
				t.Errorf("%d deliveries audited, want 1", n)
			}
			// Once it runs, the node has nothing more to do.
			l.runs(renewedID, v1new)
			if got := l.ask(l.renewed, renewedID, v1new); got != "OK" {
				t.Errorf("after the report: %s, want OK", got)
			}
			// Another certificate before the ring opens.
			l.compiled["c1"] = secretMof("v1", "newer")
			l.renew()
			l.wantVersion("second renewal", l.renewed, renewedID, v1new, secretMof("v1", "newer"))
		})
	}

	t.Run("the ring opens", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		l.renew()
		if err := store.ApproveGroupGate(l.db, l.driver, l.ring, "admin", "go"); err != nil {
			t.Fatal(err)
		}
		l.wantVersion("approved", l.renewed, renewedID, v1new, v2new)

		// The node runs v2 now. When the ring closes again, it does not go back to v1.
		l.runs(renewedID, v2new)
		l.publish("v3", "c3")
		l.wantState(store.GateStateManualWait)
		l.wantVersion("closed again", l.renewed, renewedID, v2new, "")
	})

	t.Run("the target is allowed", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		if err := store.ApproveGroupGate(l.db, l.driver, l.ring, "admin", "go"); err != nil {
			t.Fatal(err)
		}
		l.renew()
		l.wantState(store.GateStateOpen) // the approval stays
		l.wantVersion("approved ring", l.renewed, renewedID, v1old, v2new)
		l.wantVersion("other node", l.other, otherID, v1old, v2old)
	})

	t.Run("up to date in a frozen ring", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		l.runs(renewedID, v2old)
		if err := store.FreezeGroupGate(l.db, l.driver, l.ring, "admin", "stop"); err != nil {
			t.Fatal(err)
		}
		l.renew()
		l.wantVersion("renewed node", l.renewed, renewedID, v2old, v2new)
	})

	// The node was in the trash when c3 was imported: its target is still the one of c2, but
	// c3 is what a compilation gives now, with another password.
	t.Run("the imported commit is newer than the target", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		l.runs(renewedID, v2old)
		if err := store.FreezeGroupGate(l.db, l.driver, l.ring, "admin", "stop"); err != nil {
			t.Fatal(err)
		}
		if err := (store.ImportedCommitMarker{DB: l.db}).Set("c3"); err != nil {
			t.Fatal(err)
		}
		l.compiled["c3"] = secretMof("v2", "another password, new")
		l.renew()
		l.wantVersion("renewed node", l.renewed, renewedID, v2old, v2new)
	})

	t.Run("up to date, and the content changed", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		l.runs(renewedID, v2old)
		if err := store.FreezeGroupGate(l.db, l.driver, l.ring, "admin", "stop"); err != nil {
			t.Fatal(err)
		}
		l.compiled["c2"] = secretMof("v2 with a tag", "new")
		l.renew()
		l.wantVersion("renewed node", l.renewed, renewedID, v2old, "")
	})

	t.Run("no longer valid", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		l.renew()
		s := store.NewNodeStore(l.db, l.driver)
		given := func(step string, want bool) {
			t.Helper()
			mof, _, err := s.ReencryptedMof(renewedID, "srv01")
			if err != nil || (mof != nil) != want {
				t.Errorf("%s: given = %v (%v), want %v", step, mof != nil, err, want)
			}
		}
		given("reference", true)
		testutil.MustExec(t, l.db, `UPDATE agents SET deleted_at = ? WHERE agent_id = ?`, store.NowValue(l.driver), renewedID)
		given("node in the trash", false)
		testutil.MustExec(t, l.db, `UPDATE agents SET deleted_at = NULL, certificate_thumbprint = 'another' WHERE agent_id = ?`, renewedID)
		given("another certificate", false)
	})

	t.Run("only the password changes in the target", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		mof := secretMof("v1", "another password")
		if _, err := store.ImportCompiledConfigurations(l.db, []service.CompiledConfiguration{{Name: "srv01", Data: []byte(mof), Commit: "c5"}}); err != nil {
			t.Fatal(err)
		}
		if err := (store.ImportedCommitMarker{DB: l.db}).Set("c5"); err != nil {
			t.Fatal(err)
		}
		l.compiled["c5"] = secretMof("v1", "another password, new")
		l.renew()
		l.wantVersion("renewed node", l.renewed, renewedID, v1old, v1new)
	})

	for name, change := range map[string]func(l *renewalLab){
		"unknown commit": func(l *renewalLab) {
			testutil.MustExec(t, l.db, `UPDATE configuration_model SET source_commit = NULL`)
		},
		"content that changed since, because of a tag": func(l *renewalLab) { l.compiled["c1"] = secretMof("v1 with a tag", "new") },
		"node that never applied anything": func(l *renewalLab) {
			testutil.MustExec(t, l.db, `UPDATE agents SET applied_config_checksum = NULL WHERE agent_id = ?`, renewedID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := newRenewalLab(t, setup)
			change(l)
			l.renew()
			l.wantVersion("renewed node", l.renewed, renewedID, v1old, "")
		})
	}

	t.Run("maintenance, quarantine and re-registration", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		l.renew()
		l.wantVersion("reference", l.renewed, renewedID, v1old, v1new)
		for _, tc := range []struct{ name, set, undo string }{
			{"maintenance", `UPDATE agents SET maintenance = 1`, `UPDATE agents SET maintenance = 0`},
			{"quarantine", `UPDATE dsc_settings SET quarantine_enabled = 1`, `UPDATE dsc_settings SET quarantine_enabled = 0`},
			{"re-registration", `UPDATE agents SET state = 'pending_reregistration'`, `UPDATE agents SET state = 'Success'`},
		} {
			testutil.MustExec(t, l.db, tc.set)
			if tc.name == "quarantine" {
				testutil.MustExec(t, l.db, `DELETE FROM agent_group_assignments`)
				l.state()
			}
			rec := l.renewed.do(http.MethodGet, renewedID, "srv01", "", func(w http.ResponseWriter, r *http.Request) {
				dsc.ConfigurationContentHandler(store.NewNodeStore(l.db, l.driver), w, r)
			})
			if strings.Contains(rec.Body.String(), "new") {
				t.Errorf("%s: the node got the version encrypted again", tc.name)
			}
			if got := l.ask(l.renewed, renewedID, v1old); got == "GetConfiguration" {
				t.Errorf("%s: the node was told to download", tc.name)
			}
			testutil.MustExec(t, l.db, tc.undo)
			if tc.name == "quarantine" {
				testutil.MustExec(t, l.db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, ?)`, renewedID, l.ring)
				l.state()
			}
		}
		l.wantVersion("back to normal", l.renewed, renewedID, v1old, v1new)
	})
}
