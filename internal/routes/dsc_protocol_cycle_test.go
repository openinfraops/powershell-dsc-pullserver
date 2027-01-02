package routes

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestDSCProtocol_FullCycle plays the life of a node. Each step uses the answers of the steps
// before, as a node does.
func TestDSCProtocol_FullCycle(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		s.publishMOF(t, "web01", webMOF)
		s.publishModule(t, "xWebSite", "2.6.0.0", webModule)
		enableRotation(t, s)
		certA, certB := testutil.GenDSCClientCert(t), testutil.GenDSCClientCert(t)

		step := func(n int, rec *httptest.ResponseRecorder, code int) *httptest.ResponseRecorder {
			t.Helper()
			if rec.Code != code {
				t.Fatalf("step %d: status = %d, want %d (body: %q)", n, rec.Code, code, rec.Body)
			}
			return rec
		}
		// file checks the headers of a download as a node does, and returns the checksum.
		file := func(n int, rec *httptest.ResponseRecorder) string {
			t.Helper()
			checksum := rec.Header().Get("Checksum")
			if want := sha256Hex(rec.Body.Bytes()); checksum != want || rec.Header().Get("ChecksumAlgorithm") != "SHA-256" {
				t.Fatalf("step %d: Checksum = %q (%s), want %q", n, checksum, rec.Header().Get("ChecksumAlgorithm"), want)
			}
			return checksum
		}
		// ask sends GetDscAction and returns the configuration to download, "" for none.
		ask := func(n int, name, checksum string) string {
			t.Helper()
			rec := step(n, s.getDscAction(t, dscNodeID, certA, clientStatus{ConfigurationName: name, Checksum: checksum}), http.StatusOK)
			var answer schema.DscActionResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || len(answer.Details) != 1 {
				t.Fatalf("step %d: answer %q (%v)", n, rec.Body, err)
			}
			if answer.NodeStatus == "OK" {
				return ""
			}
			return answer.Details[0].ConfigurationName
		}

		step(1, s.register(t, dscNodeID, "NODE01", certA, "web01"), http.StatusOK)

		name := ask(2, "", "")
		if name != "web01" {
			t.Fatalf("step 2: configuration to download = %q, want web01", name)
		}
		checksum := file(3, step(3, s.getConfiguration(t, dscNodeID, name, certA), http.StatusOK))
		file(4, step(4, s.do(t, http.MethodGet, webModulePath, certA, nil), http.StatusOK))

		report := dscReport(dscJobID, checksum)
		step(5, s.sendReport(t, dscNodeID, certA, report), http.StatusOK)
		if got := ask(6, name, checksum); got != "" {
			t.Fatalf("step 6: configuration to download = %q, want none", got)
		}
		if got := step(7, s.getReport(t, dscNodeID, dscJobID, certA), http.StatusOK).Body.String(); got != report {
			t.Fatalf("step 7: report = %q, want %q", got, report)
		}

		next := []byte("another version of web01")
		testutil.MustExec(t, s.db, `UPDATE configuration_model SET mof_file = ?, mof_sha256 = ? WHERE name = 'web01'`, next, store.MofSHA256(next))
		if got := ask(8, name, checksum); got != name {
			t.Fatalf("step 8: configuration to download = %q, want %q", got, name)
		}

		step(9, s.rotate(t, dscNodeID, certA, rotationBody(t, certThumbprint(certB), farNotAfter)), http.StatusCreated)
		step(10, s.getDscAction(t, dscNodeID, certA, clientStatus{ConfigurationName: name, Checksum: checksum}), http.StatusForbidden)
		step(10, s.getDscAction(t, dscNodeID, certB, clientStatus{ConfigurationName: name, Checksum: checksum}), http.StatusOK)
	})
}
