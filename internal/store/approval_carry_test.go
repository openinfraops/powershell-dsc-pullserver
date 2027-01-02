package store

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

// The approval of a ring follows a node whose credentials are encrypted for a new
// certificate, and nothing else (#118).

func TestApprovalOfARenewedNode(t *testing.T) {
	checkApprovalOfARenewedNode(t, setupRolloutDB, "sqlite")
}

func TestMSSQL_ApprovalOfARenewedNode(t *testing.T) {
	checkApprovalOfARenewedNode(t, mssqlRolloutTestDB, "mssql")
}

func cmsMof(content, secret string) []byte {
	return []byte(content + " Password=-----BEGIN CMS-----" + secret + "-----END CMS-----")
}

func checkApprovalOfARenewedNode(t *testing.T, setup func(*testing.T) *sql.DB, driver string) {
	for _, tc := range []struct {
		name     string
		commit   string // of the version that was approved
		drift    bool   // the approval does not cover what the node has
		compiled service.CompiledConfiguration
		open     bool
	}{
		{name: "encrypted again", commit: "c1", compiled: service.CompiledConfiguration{Name: "cfg", Data: cmsMof("v1", "new"), Commit: "c1"}, open: true},
		{name: "other content", commit: "c1", compiled: service.CompiledConfiguration{Name: "cfg", Data: cmsMof("v2", "new"), Commit: "c1"}},
		{name: "same content, other commit: the password can be another one", commit: "c1", compiled: service.CompiledConfiguration{Name: "cfg", Data: cmsMof("v1", "new"), Commit: "c2"}},
		{name: "commit not known", commit: "", compiled: service.CompiledConfiguration{Name: "cfg", Data: cmsMof("v1", "new"), Commit: ""}},
		{name: "other configuration, with the same content", commit: "c1", compiled: service.CompiledConfiguration{Name: "cfg-b", Data: cmsMof("v1", "new"), Commit: "c1"}},
		{name: "the approval did not cover the node any more", commit: "c1", drift: true, compiled: service.CompiledConfiguration{Name: "cfg", Data: cmsMof("v1", "new"), Commit: "c1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			gid := snapshotManualRing(t, db, driver)
			publish := func(content, secret, commit string) {
				t.Helper()
				if _, err := ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "cfg", Data: cmsMof(content, secret), Commit: commit}, {Name: "cfg-b", Data: cmsMof(content, secret), Commit: commit}}); err != nil {
					t.Fatal(err)
				}
			}
			publish("v1", "old", tc.commit)
			rolloutSeedAgent(t, db, "a1", "N1", "cfg", "OLD", "Success")
			assignAgent(t, db, "a1", gid)
			if err := ApproveGroupGate(db, driver, gid, "admin", "go"); err != nil {
				t.Fatal(err)
			}
			if tc.drift {
				publish("v1", "published since", "c1")
			}
			if _, err := ImportForNewCertificate(db, []service.CompiledConfiguration{tc.compiled}, map[string]string{strings.ToLower(tc.compiled.Name): "a1"}, "a1"); err != nil {
				t.Fatal(err)
			}
			want := GateStateManualWait
			if tc.open {
				want = GateStateOpen
			}
			if gate := monitorRing(t, db, driver, gid, func() {}); gate.State != want {
				t.Errorf("ring %s (%s), want %s", gate.State, gate.BlockingReason, want)
			}
		})
	}
}

func TestAllowTargetAsRunning(t *testing.T) { checkAllowTargetAsRunning(t, setupRolloutDB) }

func TestMSSQL_AllowTargetAsRunning(t *testing.T) {
	checkAllowTargetAsRunning(t, mssqlRolloutTestDB)
}

// The target is the version that the node runs only when it replaced exactly this version,
// from the same commit.
func checkAllowTargetAsRunning(t *testing.T, setup func(*testing.T) *sql.DB) {
	type version struct{ content, secret, commit string }
	runs := version{"v1", "old", "c1"}
	for _, tc := range []struct {
		name  string
		after []version // published after the version that the node runs
		want  bool
	}{
		{"encrypted again", []version{{"v1", "new", "c1"}}, true},
		{"other commit", []version{{"v1", "new", "c2"}}, false},
		{"commit not known", []version{{"v1", "new", ""}}, false},
		{"other content", []version{{"v2", "new", "c1"}}, false},
		{"another version in between", []version{{"v1", "in between", "c1"}, {"v1", "new", "c1"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setup(t)
			rolloutSeedAgent(t, db, "a1", "N1", "cfg", MofSHA256(cmsMof(runs.content, runs.secret)), "Success")
			var running RunningVersion
			for i, v := range append([]version{runs}, tc.after...) {
				if _, err := ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "cfg", Data: cmsMof(v.content, v.secret), Commit: v.commit}}); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					var found bool
					var err error
					if running, found, err = GetRunningVersion(db, "a1"); err != nil || !found {
						t.Fatalf("running version: found = %v (%v)", found, err)
					}
				}
			}
			if got, err := AllowTargetAsRunning(db, "a1", running, "thumb"); err != nil || got != tc.want {
				t.Errorf("allowed = %v (%v), want %v", got, err, tc.want)
			}
		})
	}
}
