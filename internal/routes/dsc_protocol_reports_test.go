package routes

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// SendReport, MS-DSCPM §3.10: POST Nodes(AgentId='<guid>')/SendReport.
// GetReports, MS-DSCPM §3.11: GET Nodes(AgentId='<guid>')/Reports(JobId='<job>').

const dscJobID = "30000000-0000-0000-0000-000000000001"

// dscReport is a report of success of a node that runs the MOF with this checksum.
func dscReport(jobID, checksum string) string {
	return `{"JobId":"` + jobID + `","OperationType":"Consistency","RefreshMode":"Pull","Status":"Success","ReportFormatVersion":"2.0",` +
		`"StatusData":["{\"MetaData\":\"Author: x\",\"CurrentChecksum\":\"` + checksum + `\"}"]}`
}

func (s *dscServer) sendReport(t *testing.T, agentID string, cert *x509.Certificate, report string) *httptest.ResponseRecorder {
	t.Helper()
	return s.do(t, http.MethodPost, nodePath(agentID)+"/SendReport", cert, []byte(report))
}

func (s *dscServer) getReport(t *testing.T, agentID, jobID string, cert *x509.Certificate) *httptest.ResponseRecorder {
	t.Helper()
	return s.do(t, http.MethodGet, nodePath(agentID)+"/Reports(JobId='"+jobID+"')", cert, nil)
}

// assertReports checks the number of reports stored.
func assertReports(t *testing.T, s *dscServer, want int) {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n); err != nil {
		t.Fatalf("count the reports: %v", err)
	}
	if n != want {
		t.Errorf("%d report(s) stored, want %d", n, want)
	}
}

// assertReport checks that a report comes back with the bytes that the node sent.
func assertReport(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	assertStatus(t, rec, http.StatusOK)
	assertHeader(t, rec, "ProtocolVersion", "2.0")
	assertHeader(t, rec, "Content-Type", "application/json")
	if got := rec.Body.String(); got != want {
		t.Errorf("report = %q, want %q", got, want)
	}
}

func TestDSCProtocol_SendReport_OK(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		rec := s.sendReport(t, dscNodeID, registeredNode(t, s), dscReport(dscJobID, "AA"))
		assertStatus(t, rec, http.StatusOK)
		assertHeader(t, rec, "ProtocolVersion", "2.0")
		assertHeader(t, rec, "Content-Type", "application/json")
		if got := strings.TrimSpace(rec.Body.String()); got != "{}" {
			t.Errorf("body = %q, want {}", got)
		}
		assertReports(t, s, 1)
	})
}

func TestDSCProtocol_SendReport_InvalidJSON(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		assertStatus(t, s.sendReport(t, dscNodeID, registeredNode(t, s), "{"), http.StatusBadRequest)
		assertReports(t, s, 0)
	})
}

func TestDSCProtocol_SendReport_WrongCertificate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		registeredNode(t, s)
		assertStatus(t, s.sendReport(t, dscNodeID, otherNode(t, s), dscReport(dscJobID, "AA")), http.StatusForbidden)
		assertReports(t, s, 0)
	})
}

func TestDSCProtocol_GetReports_ExactBytes(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		report := strings.Replace(dscReport(dscJobID, "AA"), `{"JobId"`, "{\r\n  \"Unknown\" :  \"é 日\",\n\t\"JobId\"", 1)
		assertStatus(t, s.sendReport(t, dscNodeID, cert, report), http.StatusOK)
		assertReport(t, s.getReport(t, dscNodeID, dscJobID, cert), report)
	})
}

func TestDSCProtocol_GetReports_SentAgain(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		second := dscReport(dscJobID, "BB")
		assertStatus(t, s.sendReport(t, dscNodeID, cert, dscReport(dscJobID, "AA")), http.StatusOK)
		assertStatus(t, s.sendReport(t, dscNodeID, cert, second), http.StatusOK)
		assertReport(t, s.getReport(t, dscNodeID, dscJobID, cert), second)
		assertReports(t, s, 1)
	})
}

func TestDSCProtocol_GetReports_Unknown(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert, other := registeredNode(t, s), otherNode(t, s)
		assertStatus(t, s.sendReport(t, dscOtherNodeID, other, dscReport(dscJobID, "AA")), http.StatusOK)
		assertStatus(t, s.getReport(t, dscNodeID, "30000000-0000-0000-0000-0000000000ff", cert), http.StatusNotFound)
		assertStatus(t, s.getReport(t, dscNodeID, dscJobID, cert), http.StatusNotFound)
	})
}

func TestDSCProtocol_GetReports_MissingJobId(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		assertStatus(t, s.do(t, http.MethodGet, nodePath(dscNodeID)+"/Reports()", cert, nil), http.StatusBadRequest)
	})
}

func TestDSCProtocol_GetReports_WrongCertificate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := registeredNode(t, s)
		assertStatus(t, s.sendReport(t, dscNodeID, cert, dscReport(dscJobID, "AA")), http.StatusOK)
		assertStatus(t, s.getReport(t, dscNodeID, dscJobID, otherNode(t, s)), http.StatusForbidden)
	})
}
