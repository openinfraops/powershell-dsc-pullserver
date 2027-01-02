package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestBulkAgentsTagsHandler_QuarantineDBErrorFailsClosed verifies the F1/F9 fix:
// when the bulk-tag path cannot resolve a node's quarantine state (a real
// database error, not a legacy missing-table case), it fails closed — 500, no tag
// written, no audit emitted. The old IsAgentQuarantined helper returned false on a
// DB error, so the bulk write would have silently continued and left a partial,
// unaudited state.
func TestBulkAgentsTagsHandler_QuarantineDBErrorFailsClosed(t *testing.T) {
	database := setupTagTestDB(t)
	tagTestAppConfig(t, database)
	token := testutil.SeedAPIToken(t, database, "admin")

	// Break the quarantine-state read: dsc_settings exists but quarantine_enabled
	// holds a value that cannot be scanned into a bool, so the COALESCE(...) scan
	// returns a REAL error (isMissingTable/isMissingColumn are false).
	if _, err := database.Exec(`CREATE TABLE dsc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		quarantine_enabled TEXT NOT NULL
	)`); err != nil {
		t.Fatalf("create dsc_settings: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_settings (id, quarantine_enabled) VALUES (1, 'not-a-bool')`); err != nil {
		t.Fatalf("seed dsc_settings: %v", err)
	}

	for _, id := range []string{"agent-1", "agent-2"} {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, id, "NODE"); err != nil {
			t.Fatalf("seed agent %s: %v", id, err)
		}
	}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/bulk/tags", strings.NewReader(`{"agent_ids":["agent-1","agent-2"],"key":"environment","value":"prod"}`))
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "test@admin.local"))
	rec := httptest.NewRecorder()
	BulkAgentsTagsHandler(store.NewTagStore(database, ""))(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on a quarantine DB error, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// No partial state: neither agent was tagged.
	for _, id := range []string{"agent-1", "agent-2"} {
		if n := countAgentTags(t, database, id, "environment", "prod"); n != 0 {
			t.Fatalf("expected no tag written to %s, got %d", id, n)
		}
	}

	// Audit unchanged: no tag.set row was emitted for the aborted bulk write.
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'tag.set'`).Scan(&n); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected no tag.set audit row, got %d", n)
	}
}
