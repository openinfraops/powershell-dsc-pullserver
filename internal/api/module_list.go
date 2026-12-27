// GET /api/v1/modules/{name}
// GET /api/v1/modules/{name}?latest=1
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/version"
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

		var selected string
		var err error
		if v := r.URL.Query().Get("version"); !latest && v != "" {
			err = dbConn.QueryRowContext(r.Context(), "SELECT version FROM modules WHERE name = ? AND version = ?", name, v).Scan(&selected)
		} else {
			selected, err = latestModuleVersion(r.Context(), dbConn, name)
		}
		found := err == nil
		slog.Info(fmt.Sprintf("[GetModuleVersionHandler] name=%s latest=%v found=%v version=%s", name, latest, found, selected))
		resp := map[string]interface{}{
			"available": found,
			"version":   selected,
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}
}

// Module versions are stored as text, so SQL ordering puts 9.1.0 ahead of 10.0.0.
func latestModuleVersion(ctx context.Context, db *sql.DB, name string) (string, error) {
	rows, err := db.QueryContext(ctx, "SELECT version FROM modules WHERE name = ?", name)
	if err != nil {
		return "", err
	}
	defer rows.Close()

	var best string
	for rows.Next() {
		var candidate string
		if err := rows.Scan(&candidate); err != nil {
			return "", err
		}
		// Validate the first candidate too, or an invalid baseline blocks every comparison.
		baseline := best
		if baseline == "" {
			baseline = candidate
		}
		if cmp, ok := version.Compare(candidate, baseline); ok && (best == "" || cmp > 0) {
			best = candidate
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if best == "" {
		return "", sql.ErrNoRows
	}
	return best, nil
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
