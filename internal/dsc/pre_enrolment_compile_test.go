package dsc

import (
	"errors"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The compilation of one pre-enrolment, at its creation or when its tags change, must not
// replace the MOF of the active node that has its name (#139).
func TestCompileNodeFrom_PreEnrolmentWithTheNameOfAnActiveNode(t *testing.T) {
	db := testutil.SetupReregServerDB(t)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('a1', 'Web01'), ('TEMP-1', 'WEB01'), ('TEMP-2', 'WEB02')`)

	// TEMP-3 registered while its compilation waited.
	// There is no repository in this test: a node that is not refused fails later.
	for id, name := range map[string]string{"a1": "Web01", "TEMP-1": "WEB01", "TEMP-2": "WEB02", "TEMP-3": "WEB03"} {
		err := compileNodeFrom(db, store.ConfigurationRepoSettings{}, id, name, compileAsked)
		if err == nil {
			t.Fatalf("%s: no error without a repository", id)
		}
		if gone, want := errors.Is(err, errPreEnrolmentGone), id == "TEMP-3"; gone != want {
			t.Errorf("%s no longer waits = %v, want %v (%v)", id, gone, want, err)
		}
		if refused, want := errors.Is(err, errActiveNodeHasName), id == "TEMP-1"; refused != want {
			t.Errorf("%s left out = %v, want %v (%v)", id, refused, want, err)
		}
	}
}
