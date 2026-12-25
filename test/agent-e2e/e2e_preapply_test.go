package agent_e2e

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/engine"
)

type fakeDisk struct {
	free uint64
	err  error
}

func (d fakeDisk) FreeBytes(string) (uint64, error) { return d.free, d.err }

// lastReport returns the status and the errors of the newest report on the server.
func lastReport(t *testing.T, db *sql.DB) (status string, errs []string) {
	t.Helper()
	var raw string
	if err := db.QueryRow(`SELECT status, errors FROM reports WHERE agent_id = ? ORDER BY id DESC`, e2eAgentID).Scan(&status, &raw); err != nil {
		t.Fatalf("read report: %v", err)
	}
	if err := json.Unmarshal([]byte(raw), &errs); err != nil {
		t.Fatalf("errors of the report: %v", err)
	}
	return status, errs
}

// TestPreApplyFailureIsExplained: nothing reached Start-DscConfiguration, so no DSC
// run says why; the report does, without the MOF and without an HTTP body.
func TestPreApplyFailureIsExplained(t *testing.T) {
	const secret = "SECRET-MOF-CONTENT"
	module := moduleInstance("M", "1.0.0")
	for _, c := range []struct {
		name  string
		mof   string
		setup func(*e2eSrv, *engine.Engine)
		want  string // start of the only error; empty = a refusal, no error
	}{
		{"download failed", "", func(s *e2eSrv, _ *engine.Engine) { s.rec.failConfig(500, secret) }, "configuration app: download failed: "},
		{"checksum mismatch", "", func(s *e2eSrv, _ *engine.Engine) { s.rec.tamperBody("app") }, "configuration app: checksum mismatch: "},
		{"not enough disk space", "", func(_ *e2eSrv, e *engine.Engine) { e.Disk = fakeDisk{free: 10} }, "configuration app: not enough disk space: "},
		{"module missing on the server", module, func(*e2eSrv, *engine.Engine) {}, "module M 1.0.0 could not be installed: "},
		{"server refusal", "", func(s *e2eSrv, _ *engine.Engine) { s.rec.failConfig(403, secret) }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := startServerWrapped(t)
			seedConfig(t, srv.db, "app", []byte(c.mof+"// "+secret))
			seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
			disableQuarantine(t, srv.db)
			eng, fs, _, _, _ := newE2EEngine(t, srv, false)
			c.setup(srv, eng)
			if err := eng.Run(context.Background()); err == nil {
				t.Fatal("Run must fail")
			}
			if fs.applied {
				t.Fatal("something was applied")
			}
			status, errs := lastReport(t, srv.db)
			if strings.Contains(strings.Join(errs, " "), secret) {
				t.Fatalf("MOF content or HTTP body in the report: %q", errs)
			}
			if c.want == "" {
				if status != "Success" || len(errs) != 0 {
					t.Fatalf("a refusal is not a failure: %s %q", status, errs)
				}
				return
			}
			if status != "Failure" || len(errs) != 1 || !strings.HasPrefix(errs[0], c.want) || len(errs[0]) == len(c.want) {
				t.Fatalf("report = %s %q, want Failure and one error %q...", status, errs, c.want)
			}
		})
	}
}

// TestDiskSpaceUnknownGoesOn: a free space that cannot be read does not stop the node.
func TestDiskSpaceUnknownGoesOn(t *testing.T) {
	srv := startServerWrapped(t)
	cs := seedConfig(t, srv.db, "app", []byte("// mof app"))
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)
	eng, fs, _, _, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", cs)}
	eng.Disk = fakeDisk{err: errors.New("access denied")}
	if err := eng.Run(context.Background()); err != nil || !fs.applied {
		t.Fatalf("Run = %v, applied = %v", err, fs.applied)
	}
}
