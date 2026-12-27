// GET /api/v1/modules/{name}
// GET /api/v1/modules/{name}?latest=1
package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
)

// compareModuleVersions compares two dotted version strings numerically per
// segment (so 10.0.0 > 9.1.0), falling back to lexical order for non-numeric
// segments.
func compareModuleVersions(a, b string) int {
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	n := len(ap)
	if len(bp) > n {
		n = len(bp)
	}
	for i := 0; i < n; i++ {
		if i >= len(ap) {
			return -1
		}
		if i >= len(bp) {
			return 1
		}
		ai, aerr := strconv.Atoi(ap[i])
		bi, berr := strconv.Atoi(bp[i])
		if aerr == nil && berr == nil {
			if ai != bi {
				if ai < bi {
					return -1
				}
				return 1
			}
			continue
		}
		if ap[i] != bp[i] {
			if ap[i] < bp[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func selectLatestModuleVersion(dbConn *sql.DB, name string) (string, bool) {
	rows, err := dbConn.Query("SELECT version FROM modules WHERE name = ?", name)
	if err != nil {
		return "", false
	}
	defer rows.Close()
	var best string
	found := false
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			continue
		}
		if !found || compareModuleVersions(v, best) > 0 {
			best = v
			found = true
		}
	}
	return best, found
}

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

		// If latest=1 (or no version given), return the highest version numerically
		var version string
		var found bool
		if latest {
			version, found = selectLatestModuleVersion(dbConn, name)
		} else if v := r.URL.Query().Get("version"); v != "" {
			row := dbConn.QueryRow("SELECT version FROM modules WHERE name = ? AND version = ?", name, v)
			err := row.Scan(&version)
			found = (err == nil)
		} else {
			version, found = selectLatestModuleVersion(dbConn, name)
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
