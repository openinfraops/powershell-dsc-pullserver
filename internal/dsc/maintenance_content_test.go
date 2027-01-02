package dsc

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

func requestMof(database *sql.DB, cert *x509.Certificate, agentID, config string) (int, string) {
	req := httptest.NewRequest(http.MethodGet, "/PSDSCPullServer.svc/x/ConfigurationContent", nil)
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.SetPathValue("config", "Configurations(ConfigurationName='"+config+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	rec := httptest.NewRecorder()
	ConfigurationContentHandler(store.NewNodeStore(database, "sqlite"), rec, req)
	return rec.Code, rec.Body.String()
}

// A node in maintenance keeps the version that it runs, on every endpoint (#41): the
// server goes on answering, but never with a new version.
func TestMaintenance_KeepsTheAppliedVersion(t *testing.T) {
	database := setupSoftDeleteTestDB(t, true)
	const id = dscAgentID
	cert := testutil.GenDSCClientCert(t)
	seedAgentWithThumb(t, database, id, certThumbprint(cert), sql.NullString{})
	testutil.MustExec(t, database, `UPDATE dsc_settings SET quarantine_enabled = 0 WHERE id = 1`)
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'web')`, id)
	for name, mof := range map[string]string{"web-20260101_000000.000": "v1", "web": "v2"} {
		testutil.MustExec(t, database, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, mof_sha256) VALUES (?, 'web', 'test', ?, ?)`,
			name, []byte(mof), store.MofSHA256([]byte(mof)))
	}
	testutil.MustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES ('xMod', '1.0', 'AA', ?)`, []byte("zip"))
	v1, v2 := store.MofSHA256([]byte("v1")), store.MofSHA256([]byte("v2"))

	for _, tc := range []struct {
		name        string
		maintenance int
		applied     string
		ringsPaused bool
		code        int
		mof         string
	}{
		{"not in maintenance", 0, v1, false, http.StatusOK, "v2"},
		{"a new version is published", 1, v1, false, http.StatusOK, "v1"},
		{"already up to date", 1, v2, false, http.StatusOK, "v2"},
		{"nothing applied yet", 1, "", false, http.StatusForbidden, ""},
		{"applied version purged", 1, "UNKNOWN", false, http.StatusForbidden, ""},
		{"ring closed, not in maintenance", 0, v1, true, http.StatusForbidden, ""},
		{"ring closed, its own version", 1, v1, true, http.StatusOK, "v1"},
		{"ring closed, reports the new version", 1, v2, true, http.StatusForbidden, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutil.MustExec(t, database, `UPDATE agents SET maintenance = ?, applied_config_checksum = ? WHERE agent_id = ?`, tc.maintenance, tc.applied, id)
			testutil.MustExec(t, database, `UPDATE dsc_settings SET group_deployment_enabled = ?, group_deployment_paused = ? WHERE id = 1`, tc.ringsPaused, tc.ringsPaused)
			code, body := requestMof(database, cert, id, "web")
			if code != tc.code || (code == http.StatusOK && body != tc.mof) {
				t.Errorf("got %d %q, want %d %q", code, body, tc.code, tc.mof)
			}
			if tc.maintenance == 1 && !tc.ringsPaused {
				// The version that the node keeps may need a module again.
				if code := requestModule(database, cert); code != http.StatusOK {
					t.Errorf("module: %d, want 200", code)
				}
				if code, _ := requestMof(database, cert, id, "other"); code == http.StatusOK {
					t.Error("the configuration of another node was served")
				}
			}
		})
	}
}
