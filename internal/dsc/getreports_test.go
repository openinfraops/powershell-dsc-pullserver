package dsc

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

func TestExtractJobId(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "Reports(JobId='11111111-2222-3333-4444-555555555555')", want: "11111111-2222-3333-4444-555555555555"},
		{in: `Reports(JobId="11111111-2222-3333-4444-555555555555")`, want: "11111111-2222-3333-4444-555555555555"},
		{in: "11111111-2222-3333-4444-555555555555", want: "11111111-2222-3333-4444-555555555555"},
		{in: "Reports(", want: ""},
		{in: "", want: ""},
	}
	for _, c := range cases {
		if got := extractJobId(c.in); got != c.want {
			t.Errorf("extractJobId(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestGetReportsHandler_RawJSON(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, true)
	nodeStore := store.NewNodeStore(database, "")
	if _, err := database.Exec(`CREATE TABLE reports (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT,
		job_id TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		raw_json TEXT)`); err != nil {
		t.Fatal(err)
	}

	cert := testutil.GenDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	thumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09b8df8d-2a1e-11ee-84b4-005056b8d6be"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		agentID, "NODE", thumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	const rawJSON = `{"JobId":"11111111-2222-3333-4444-555555555555","Status":"Success"}`
	if _, err := database.Exec(`INSERT INTO reports (agent_id, job_id, raw_json) VALUES (?, ?, ?)`, agentID, "11111111-2222-3333-4444-555555555555", rawJSON); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/Reports(JobId='11111111-2222-3333-4444-555555555555')", nil)
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.SetPathValue("reports", "Reports(JobId='11111111-2222-3333-4444-555555555555')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	GetReportsHandler(nodeStore, rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != rawJSON {
		t.Fatalf("expected raw report JSON %q, got %q", rawJSON, got)
	}
	if got := rec.Header().Get("ProtocolVersion"); got != "2.0" {
		t.Fatalf("expected ProtocolVersion 2.0, got %q", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("expected Content-Type application/json, got %q", got)
	}
}

// TestGetReportsHandler_LogInjectionNeutralized is the regression test for the
// log-line injection finding: the request-derived AgentId/JobId were written to
// the standard logger with %s, so an embedded CR/LF (a URL-encoded %0a decoded
// by the mux into a real newline) forged extra log lines. The handler now
// sanitizes both identifiers with logs.SanitizeLogMessage before logging, so the
// attacker-controlled value can no longer break out onto a new physical line.
func TestGetReportsHandler_LogInjectionNeutralized(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, false)
	nodeStore := store.NewNodeStore(database, "")
	if _, err := database.Exec(`CREATE TABLE reports (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id TEXT,
		job_id TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		raw_json TEXT)`); err != nil {
		t.Fatal(err)
	}

	// Attacker-controlled JobId carrying an embedded CR/LF. extractJobId
	// preserves it (it only trims surrounding whitespace/quotes).
	const injectedJobID = "11111111-2222-3333-4444-555555555555\nFAKE"
	if !strings.Contains(injectedJobID, "\n") {
		t.Fatal("test setup: injectedJobID must contain a newline")
	}

	// Production logs via log/slog (OPT4/F25). Install a debug-level handler and
	// capture the rendered lines through the logs.SetTestWriter test seam; the
	// level is debug so the initial per-request line (as the comment above
	// describes) is emitted alongside the not-found line.
	var buf bytes.Buffer
	savedLogger := logs.CurrentSlog()
	logs.SetupSlog("debug", "text")
	logs.SetTestWriter(&buf)
	t.Cleanup(func() {
		logs.SetTestWriter(nil)
		logs.SetSlog(savedLogger)
	})

	req := httptest.NewRequest(http.MethodGet, "/PSDSCPullServer.svc/", nil)
	req.SetPathValue("node", "Nodes(AgentId='09b8df8d-2a1e-11ee-84b4-005056b8d6be')")
	req.SetPathValue("reports", "Reports(JobId='"+injectedJobID+"')")

	rec := httptest.NewRecorder()
	GetReportsHandler(nodeStore, rec, req)

	// Client-certificate validation is disabled, so the binding check passes and
	// the handler reaches the not-found log path (no matching report).
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	out := buf.String()
	// The handler emits exactly two log records (the initial line and the
	// not-found line). Any extra newline means an attacker-controlled CR/LF was
	// reproduced as a real line break.
	if n := strings.Count(out, "\n"); n > 2 {
		t.Fatalf("log-line injection: attacker-controlled newline produced %d physical lines (want <= 2):\n%s", n, out)
	}
	if !strings.Contains(out, "FAKE") {
		t.Fatalf("expected the injected value to appear (sanitized) in the log, got:\n%s", out)
	}
}
