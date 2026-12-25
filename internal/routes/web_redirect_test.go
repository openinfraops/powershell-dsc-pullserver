package routes

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRedirectOldRingsPath covers the legacy /web/admin/* -> /web/rings/*
// redirect used for the paths moved by the "consolidate deployment rings" change.
// The handler returns a 301 and rebuilds the Location only from r.URL.Path, so
// the query string is deliberately dropped and a prefix-sibling path keeps its
// suffix rather than collapsing to the bare new prefix.
func TestRedirectOldRingsPath(t *testing.T) {
	cases := []struct {
		name       string
		oldPrefix  string
		newPrefix  string
		path       string
		query      string
		wantStatus int
		wantLoc    string
	}{
		{
			name:       "groups root",
			oldPrefix:  "/web/admin/groups",
			newPrefix:  "/web/rings/groups",
			path:       "/web/admin/groups",
			wantStatus: http.StatusMovedPermanently,
			wantLoc:    "/web/rings/groups",
		},
		{
			name:       "groups subpath",
			oldPrefix:  "/web/admin/groups",
			newPrefix:  "/web/rings/groups",
			path:       "/web/admin/groups/12",
			wantStatus: http.StatusMovedPermanently,
			wantLoc:    "/web/rings/groups/12",
		},
		{
			name:       "rollout subpath",
			oldPrefix:  "/web/admin/rollout",
			newPrefix:  "/web/rings/rollout",
			path:       "/web/admin/rollout/3",
			wantStatus: http.StatusMovedPermanently,
			wantLoc:    "/web/rings/rollout/3",
		},
		{
			// A path that only shares the prefix must keep its own suffix rather than
			// collapsing to the new prefix (no "wrong target").
			name:       "groups prefix sibling",
			oldPrefix:  "/web/admin/groups",
			newPrefix:  "/web/rings/groups",
			path:       "/web/admin/groupsX",
			wantStatus: http.StatusMovedPermanently,
			wantLoc:    "/web/rings/groupsX",
		},
		{
			// The query string is not carried over: Location is built purely from the
			// path, so the redirect target has no query string.
			name:       "query string dropped",
			oldPrefix:  "/web/admin/groups",
			newPrefix:  "/web/rings/groups",
			path:       "/web/admin/groups/12",
			query:      "?tab=members",
			wantStatus: http.StatusMovedPermanently,
			wantLoc:    "/web/rings/groups/12",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := redirectOldRingsPath(c.oldPrefix, c.newPrefix)
			req := httptest.NewRequest(http.MethodGet, c.path+c.query, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)

			if w.Code != c.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, c.wantStatus)
			}
			if got := w.Header().Get("Location"); got != c.wantLoc {
				t.Fatalf("Location = %q, want %q", got, c.wantLoc)
			}
		})
	}
}
