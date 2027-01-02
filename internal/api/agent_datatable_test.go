package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// TestListAgentsDataTable_CertAtRisk verifies that the server-side filter
// cert_at_risk=true reduces the list to nodes whose certificate is expired or
// expiring soon (plus nodes without a certificate), and EXCLUDES nodes whose
// certificate is valid and far from expiry.
func TestListAgentsDataTable_CertAtRisk(t *testing.T) {
	database := testutil.SetupAgentsDB(t)

	// Three nodes: expired certificate, valid certificate (far out), no cert.
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_notafter, state) VALUES (?, ?, ?, ?)`,
		"at-risk", "AT-RISK", "2020-01-01 00:00:00", "success"); err != nil {
		t.Fatalf("seed at-risk: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_notafter, state) VALUES (?, ?, ?, ?)`,
		"valid", "VALID", "2030-01-01 00:00:00", "success"); err != nil {
		t.Fatalf("seed valid: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_notafter, state) VALUES (?, ?, ?, ?)`,
		"no-cert", "NO-CERT", "", "success"); err != nil {
		t.Fatalf("seed no-cert: %v", err)
	}

	// Inject the shared DB and the config (sqlite driver).
	oldShared := store.Shared()
	oldAppConfig := config.Current
	defer func() {
		store.SetShared(oldShared)
		config.Current = oldAppConfig
	}()
	store.SetShared(database)
	config.Current = &config.AppConfig{
		Database: config.DBConfig{Driver: "sqlite"},
	}

	q := url.Values{}
	q.Set("draw", "1")
	q.Set("start", "0")
	q.Set("length", "25")
	q.Set("order[0][column]", "1")
	q.Set("order[0][dir]", "asc")
	q.Set("cert_at_risk", "true")
	q.Set("search[value]", "")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents?"+q.Encode(), nil)
	rec := httptest.NewRecorder()
	ListAgentsDataTableHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var resp struct {
		Draw            int `json:"draw"`
		RecordsTotal    int `json:"recordsTotal"`
		RecordsFiltered int `json:"recordsFiltered"`
		Data            []struct {
			AgentID string `json:"agent_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v (body: %s)", err, rec.Body.String())
	}

	// With the filter, the node with a valid certificate (2030) must be EXCLUDED.
	for _, row := range resp.Data {
		if row.AgentID == "valid" {
			t.Fatalf("expected 'valid' node to be filtered out, but it was returned; data=%+v", resp.Data)
		}
	}
	// At least the at-risk node (and the no-cert node) must be present.
	seen := map[string]bool{}
	for _, row := range resp.Data {
		seen[row.AgentID] = true
	}
	if !seen["at-risk"] {
		t.Fatalf("expected at-risk node to be returned, but it was not; data=%+v", resp.Data)
	}
	if !seen["no-cert"] {
		t.Fatalf("expected no-cert node to be returned (clause includes empty certs); data=%+v", resp.Data)
	}
}
