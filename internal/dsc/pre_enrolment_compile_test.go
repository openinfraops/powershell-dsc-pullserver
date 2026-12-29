package dsc

import (
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

// The compilation of one pre-enrolment, at its creation or when its tags change, must not
// replace the MOF of the active node that has its name (#139).
func TestCompileNodeFrom_PreEnrolmentWithTheNameOfAnActiveNode(t *testing.T) {
	db := testutil.SetupReregServerDB(t)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('a1', 'Web01'), ('TEMP-1', 'WEB01'), ('TEMP-2', 'WEB02')`)

	// There is no repository in this test: a node that is not refused fails later.
	for id, name := range map[string]string{"a1": "Web01", "TEMP-1": "WEB01", "TEMP-2": "WEB02"} {
		err := compileNodeFrom(db, store.ConfigurationRepoSettings{}, id, name)
		if err == nil {
			t.Fatalf("%s: no error without a repository", id)
		}
		refused := strings.Contains(err.Error(), "an active node has the name of this pre-enrolment")
		if want := id == "TEMP-1"; refused != want {
			t.Errorf("%s left out = %v, want %v (%v)", id, refused, want, err)
		}
	}
}
