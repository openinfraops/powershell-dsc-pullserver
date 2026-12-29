package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSetUserActiveHandler_ActiveQuery(t *testing.T) {
	setUserActorAppConfig(t)
	for _, tc := range []struct {
		name, query string
		startActive bool
		wantStatus  int
		wantActive  bool
	}{
		{"missing", "", true, http.StatusBadRequest, true},
		{"empty", "?active=", true, http.StatusBadRequest, true},
		{"unknown", "?active=maybe", true, http.StatusBadRequest, true},
		{"true", "?active=true", false, http.StatusNoContent, true},
		{"one", "?active=1", false, http.StatusNoContent, true},
		{"false", "?active=false", true, http.StatusNoContent, false},
		{"zero", "?active=0", true, http.StatusNoContent, false},
		{"mixed case true", "?active=TrUe", false, http.StatusNoContent, true},
		{"mixed case false", "?active=FaLsE", true, http.StatusNoContent, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := newUserActorTestDB(t)
			id := seedUserRow(t, database, "target@example.com", "x")
			if _, err := database.Exec(`UPDATE users SET is_active = ? WHERE id = ?`, tc.startActive, id); err != nil {
				t.Fatalf("set initial user state: %v", err)
			}

			req := httptest.NewRequest(http.MethodPost, "/api/v1/users/"+itoa(id)+"/active"+tc.query, nil)
			req.SetPathValue("id", itoa(id))
			rec := httptest.NewRecorder()
			SetUserActiveHandler(database)(rec, req)

			if rec.Code != tc.wantStatus {
				t.Errorf("expected %d, got %d (body: %s)", tc.wantStatus, rec.Code, rec.Body.String())
			}
			var active bool
			if err := database.QueryRow(`SELECT is_active FROM users WHERE id = ?`, id).Scan(&active); err != nil {
				t.Fatalf("read user state: %v", err)
			}
			if active != tc.wantActive {
				t.Errorf("expected is_active=%t, got %t", tc.wantActive, active)
			}
		})
	}
}
