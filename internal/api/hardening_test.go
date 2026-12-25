package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestRawErrorNotLeakedToClient drives a handler through a database error (a
// closed pool) and asserts that the response body carries only a generic
// message — never a SQL fragment, table name or driver text (T8 hardening).
func TestRawErrorNotLeakedToClient(t *testing.T) {
	database := setupMonitoringDB(t)
	database.Close() // simulate a database outage

	h := ListUsersHandler(database)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Internal error") {
		t.Fatalf("body = %q, want the generic 'Internal error'", body)
	}
	// These tokens would indicate a SQL/table/driver detail leaking to the client.
	for _, leak := range []string{"sql", "database is closed", "closed", "SELECT", "FROM users", "driver", "scan"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(leak)) {
			t.Fatalf("response body leaks %q: %q", leak, body)
		}
	}
}
