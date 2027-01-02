package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestErrorGroupsDataTableHandler verifies the DataTables server-side endpoint:
// the sort column/direction are validated against an allow-list (an arbitrary
// order[0][column] value never reaches the SQL text as user input), a search
// containing SQL metacharacters is handled safely, the basic shape is returned,
// and a non-GET request is refused.
func TestErrorGroupsDataTableHandler(t *testing.T) {
	db := setupMigratedAPI(t)
	testutil.MustExec(t, db, `INSERT INTO error_groups (fingerprint, category, resource_type, sample_message, first_seen, last_seen, first_config_version, status) VALUES ('fp-1','config','Resource','Sample message','2026-01-01 00:00:00','2026-01-02 00:00:00','v1','open')`)

	h := ErrorGroupsDataTableHandler(db)

	// Basic call -> 200 with the DataTables shape.
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, "/api/v1/error_groups?draw=1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("basic call: status %d (body=%s)", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp["draw"] != float64(1) {
		t.Fatalf("draw = %v, want 1", resp["draw"])
	}
	for _, k := range []string{"recordsTotal", "recordsFiltered", "data"} {
		if _, ok := resp[k]; !ok {
			t.Fatalf("response missing %q key", k)
		}
	}

	// A non-listed sort column index is normalized to a safe token (no SQL error).
	w2 := httptest.NewRecorder()
	h(w2, httptest.NewRequest(http.MethodGet, "/api/v1/error_groups?draw=2&order[0][column]=999&order[0][dir]=desc", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("non-listed sort column: status %d (body=%s)", w2.Code, w2.Body.String())
	}

	// A listed column + direction is accepted.
	w3 := httptest.NewRecorder()
	h(w3, httptest.NewRequest(http.MethodGet, "/api/v1/error_groups?draw=3&order[0][column]=8&order[0][dir]=desc", nil))
	if w3.Code != http.StatusOK {
		t.Fatalf("listed sort column: status %d (body=%s)", w3.Code, w3.Body.String())
	}

	// A search value containing SQL metacharacters returns normally (bound param).
	w4 := httptest.NewRecorder()
	h(w4, httptest.NewRequest(http.MethodGet, "/api/v1/error_groups?draw=4&search[value]="+url.QueryEscape("' OR 1=1 --"), nil))
	if w4.Code != http.StatusOK {
		t.Fatalf("search with SQL metacharacters: status %d (body=%s)", w4.Code, w4.Body.String())
	}

	// Non-GET is refused.
	w5 := httptest.NewRecorder()
	h(w5, httptest.NewRequest(http.MethodPost, "/api/v1/error_groups", nil))
	if w5.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: status %d, want 405", w5.Code)
	}
}
