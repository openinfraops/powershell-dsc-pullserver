package api

import (
	"encoding/json"
	"net/http"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// AgentTagsOptionsHandler returns the distinct tag keys present on the
// nodes, to feed the tag filter/selector of the Nodes page. The store is injected
// at route registration (OPT6/F24).
//
//	GET /api/v1/agents/tags/options
func AgentTagsOptionsHandler(s *store.TagStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		keys, err := s.DistinctTagKeys()
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": keys})
	}
}
