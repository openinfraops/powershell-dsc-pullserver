// GET /api/v1/modules/{name}
// GET /api/v1/modules/{name}?latest=1
package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

func GetModuleVersionHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Get the module name from the URL
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) < 5 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		name := parts[len(parts)-1]
		// Clean the module name to avoid stray-character issues
		name = strings.Trim(name, " \"'{}[];:")
		latest := r.URL.Query().Get("latest") == "1"

		// If latest=1, return the most recent version
		var version string
		var found bool
		query := ""
		if store.IsMSSQL(config.Current.Database.Driver) {
			query = "SELECT TOP 1 version FROM modules WHERE name = ? ORDER BY version DESC"
		} else {
			query = "SELECT version FROM modules WHERE name = ? ORDER BY version DESC LIMIT 1"
		}
		if latest {
			row := dbConn.QueryRow(query, name)
			err := row.Scan(&version)
			found = (err == nil)
		} else if v := r.URL.Query().Get("version"); v != "" {
			row := dbConn.QueryRow("SELECT version FROM modules WHERE name = ? AND version = ?", name, v)
			err := row.Scan(&version)
			found = (err == nil)
		} else {
			row := dbConn.QueryRow(query, name)
			err := row.Scan(&version)
			found = (err == nil)
		}
		slog.Info(fmt.Sprintf("[GetModuleVersionHandler] name=%s latest=%v found=%v version=%s", name, latest, found, version))
		resp := map[string]interface{}{
			"available": found,
			"version":   version,
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}
}

type ModuleInfo struct {
	ID         int    `json:"id"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Checksum   string `json:"checksum"`
	UploadedAt string `json:"uploaded_at"`
}

func ModuleListHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Support the ?count=1 option
		if r.URL.Query().Get("count") == "1" {
			var count int
			err := db.QueryRow("SELECT COUNT(*) FROM modules").Scan(&count)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				w.Write([]byte("DB error"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]int{"count": count})
			return
		}
		rows, err := db.Query(`SELECT id, name, version, checksum, uploaded_at FROM modules ORDER BY uploaded_at DESC`)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("DB error"))
			return
		}
		defer rows.Close()
		var modules []ModuleInfo
		for rows.Next() {
			var m ModuleInfo
			if err := rows.Scan(&m.ID, &m.Name, &m.Version, &m.Checksum, &m.UploadedAt); err != nil {
				continue
			}
			modules = append(modules, m)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(modules)
	}
}
