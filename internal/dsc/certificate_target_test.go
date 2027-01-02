package dsc_test

import (
	"database/sql"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// A new certificate encrypts the target again, it does not publish another version.

func TestRenewedCertificateKeepsTheTarget(t *testing.T) {
	checkRenewalKeepsTheTarget(t, testutil.SetupReregServerDB)
}

func TestMSSQL_RenewedCertificateKeepsTheTarget(t *testing.T) {
	checkRenewalKeepsTheTarget(t, testutil.SetupMSSQLReregServerDB)
}

func checkRenewalKeepsTheTarget(t *testing.T, setup func(*testing.T) *sql.DB) {
	v1old, v1new, v2old, v2new := secretMof("v1", "old"), secretMof("v1", "new"), secretMof("v2", "old"), secretMof("v2", "new")
	target := func(l *renewalLab) (mof string, marked int) {
		l.t.Helper()
		var data []byte
		if err := l.db.QueryRow(`SELECT mof_file FROM configuration_model WHERE name = 'srv01'`).Scan(&data); err != nil {
			l.t.Fatal(err)
		}
		if err := l.db.QueryRow(`SELECT CAST(needs_recompile AS INT) FROM agents WHERE agent_id = ?`, renewedID).Scan(&marked); err != nil {
			l.t.Fatal(err)
		}
		return string(data), marked
	}
	wantTarget := func(l *renewalLab, want string, wantMarked int) {
		l.t.Helper()
		if mof, marked := target(l); mof != want || marked != wantMarked {
			l.t.Errorf("target = %q, needs_recompile = %d; want %q, %d", mof, marked, want, wantMarked)
		}
	}
	backToV1 := func(l *renewalLab) {
		l.t.Helper()
		var active, old int64
		if err := l.db.QueryRow(`SELECT id, previous_id FROM configuration_model WHERE name = 'srv01'`).Scan(&active, &old); err != nil {
			l.t.Fatal(err)
		}
		if err := store.RevertConfigurationModel(l.db, l.driver, "srv01", active, old); err != nil {
			l.t.Fatal(err)
		}
	}

	// c2 is bad: an administrator went back to v1 in the console.
	t.Run("old version restored, automatic ring", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		if err := store.SaveRolloutPolicy(l.db, l.driver, store.RolloutPolicy{GroupID: l.ring, GateEnabled: true, PromotionMode: "auto", PromotionPercent: 100, FailureTolerancePct: 100}); err != nil {
			t.Fatal(err)
		}
		backToV1(l)
		l.renew()
		l.wantVersion("renewed node", l.renewed, renewedID, v1old, v1new)
		wantTarget(l, v1new, 0)
	})

	t.Run("old version restored and approved", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		backToV1(l)
		if err := store.ApproveGroupGate(l.db, l.driver, l.ring, "admin", "back to v1"); err != nil {
			t.Fatal(err)
		}
		l.renew()
		l.wantState(store.GateStateOpen)
		l.wantVersion("renewed node", l.renewed, renewedID, v1old, v1new)
	})

	t.Run("old version restored, without rings", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		testutil.MustExec(t, l.db, `UPDATE dsc_settings SET group_deployment_enabled = 0 WHERE id = 1`)
		backToV1(l)
		l.renew()
		wantTarget(l, v1new, 0)
	})

	// One commit cannot give both: the last imported one is used, as for any compilation.
	t.Run("configurations of several commits", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		backToV1(l)
		if _, err := store.ImportCompiledConfigurations(l.db, []service.CompiledConfiguration{{Name: "aa-second", Data: []byte("second"), Commit: "c2"}}); err != nil {
			t.Fatal(err)
		}
		testutil.MustExec(t, l.db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'aa-second')`, renewedID)
		l.renew()
		wantTarget(l, v2new, 0)
	})

	// The compilation of the target fails once: this does not mean that the MOF of the node
	// has no credential.
	t.Run("target that does not compile", func(t *testing.T) {
		l := newRenewalLab(t, setup)
		l.runs(renewedID, v2old)
		if err := store.FreezeGroupGate(l.db, l.driver, l.ring, "admin", "stop"); err != nil {
			t.Fatal(err)
		}
		calls := 0
		t.Cleanup(dsc.SetRepositoryCompiler(func(commit string) []service.CompiledConfiguration {
			if calls++; calls == 1 {
				return []service.CompiledConfiguration{{Name: "srv01"}}
			}
			return []service.CompiledConfiguration{{Name: "srv01", Data: []byte(l.compiled[commit]), Commit: commit}}
		}))
		l.renew()
		l.wantVersion("renewed node", l.renewed, renewedID, v2old, v2new)
		wantTarget(l, v2old, 1)
	})

	// Without its tags or its configurations, the MOF would be another one.
	for _, table := range []string{"agent_tags", "properties"} {
		t.Run("cannot read "+table, func(t *testing.T) {
			l := newRenewalLab(t, setup)
			rename := func(from, to string) {
				t.Helper()
				if store.IsMSSQL(l.driver) {
					testutil.MustExec(t, l.db, `EXEC sp_rename '`+from+`', '`+to+`'`)
				} else {
					testutil.MustExec(t, l.db, `ALTER TABLE `+from+` RENAME TO `+to)
				}
			}
			rename(table, table+"_away")
			l.renew()
			rename(table+"_away", table)
			wantTarget(l, v2old, 1)
		})
	}
}
