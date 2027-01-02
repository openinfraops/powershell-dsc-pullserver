package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// searchAgentItem is a search result on the nodes side.
type searchAgentItem struct {
	AgentID               string `json:"agent_id"`
	NodeName              string `json:"node_name"`
	State                 string `json:"state"`
	CertificateThumbprint string `json:"certificate_thumbprint"`
}

// searchConfigItem is a search result on the configurations side (active version only).
type searchConfigItem struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	OriginalName string `json:"original_name"`
	UploadedBy   string `json:"uploaded_by"`
}

// searchModuleItem is a search result on the modules side.
type searchModuleItem struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// searchResponse groups the global search results.
type searchResponse struct {
	Agents         []searchAgentItem  `json:"agents"`
	Configurations []searchConfigItem `json:"configurations"`
	Modules        []searchModuleItem `json:"modules"`
}

// maxSearchResults limits the number of results returned per category.
const maxSearchResults = 10

// GlobalSearchHandler performs a cross-cutting search across nodes,
// configurations and modules.
//
//	GET /api/v1/search?q=x
func GlobalSearchHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		q := strings.TrimSpace(r.URL.Query().Get("q"))
		if q == "" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(searchResponse{
				Agents:         []searchAgentItem{},
				Configurations: []searchConfigItem{},
				Modules:        []searchModuleItem{},
			})
			return
		}

		database := dbConn

		isMSSQL := store.IsMSSQL(config.Current.Database.Driver)
		// LIMIT is not valid in T-SQL (MSSQL): we use OFFSET/FETCH.
		limitClause := "LIMIT ?"
		if isMSSQL {
			limitClause = "OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY"
		}

		pattern := "%" + q + "%"
		resp := searchResponse{
			Agents:         make([]searchAgentItem, 0),
			Configurations: make([]searchConfigItem, 0),
			Modules:        make([]searchModuleItem, 0),
		}

		// Nodes (active only): name, id, or certificate thumbprint.
		agentRows, err := database.Query(
			`SELECT agent_id, COALESCE(node_name, ''), COALESCE(state, ''), COALESCE(certificate_thumbprint, '')
		 FROM agents
		 WHERE deleted_at IS NULL
		   AND (COALESCE(node_name, '') LIKE ? OR agent_id LIKE ? OR COALESCE(certificate_thumbprint, '') LIKE ?)
		 ORDER BY COALESCE(node_name, '')
		 `+limitClause, pattern, pattern, pattern, maxSearchResults)
		if err != nil {
			logs.Warnf("[SEARCH] agents query: %s", err.Error())
		} else {
			defer agentRows.Close()
			for agentRows.Next() {
				var a searchAgentItem
				if agentRows.Scan(&a.AgentID, &a.NodeName, &a.State, &a.CertificateThumbprint) == nil {
					resp.Agents = append(resp.Agents, a)
				}
			}
		}

		// Configurations: active versions only (original_name = name).
		configRows, err := database.Query(
			`SELECT id, name, COALESCE(original_name, ''), COALESCE(uploaded_by, '')
		 FROM configuration_model
		 WHERE original_name = name
		   AND (name LIKE ? OR COALESCE(original_name, '') LIKE ?)
		 ORDER BY name
		 `+limitClause, pattern, pattern, maxSearchResults)
		if err != nil {
			logs.Warnf("[SEARCH] configurations query: %s", err.Error())
		} else {
			defer configRows.Close()
			for configRows.Next() {
				var c searchConfigItem
				if configRows.Scan(&c.ID, &c.Name, &c.OriginalName, &c.UploadedBy) == nil {
					resp.Configurations = append(resp.Configurations, c)
				}
			}
		}

		// Modules: name.
		moduleRows, err := database.Query(
			`SELECT id, name, COALESCE(version, '') FROM modules WHERE name LIKE ? ORDER BY name `+limitClause,
			pattern, maxSearchResults)
		if err != nil {
			logs.Warnf("[SEARCH] modules query: %s", err.Error())
		} else {
			defer moduleRows.Close()
			for moduleRows.Next() {
				var m searchModuleItem
				if moduleRows.Scan(&m.ID, &m.Name, &m.Version) == nil {
					resp.Modules = append(resp.Modules, m)
				}
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}
}
