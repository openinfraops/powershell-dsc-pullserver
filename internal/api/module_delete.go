package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// findConfigsUsingModule returns the names of current configurations whose MOF
// declares a dependency on the exact module name and version.
func findConfigsUsingModule(db *sql.DB, modName, modVersion string) ([]string, error) {
	rows, err := db.Query(`SELECT name, mof_file FROM configuration_model WHERE original_name IS NULL OR original_name = '' OR name = original_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var usedBy []string
	for rows.Next() {
		var cfgName string
		var mofBytes []byte
		if err := rows.Scan(&cfgName, &mofBytes); err != nil {
			return nil, err
		}
		for _, m := range parseModulesFromMOFBytes(mofBytes) {
			n, _ := m["name"].(string)
			v, _ := m["version"].(string)
			if strings.EqualFold(n, modName) && v == modVersion {
				usedBy = append(usedBy, cfgName)
				break
			}
		}
	}
	return usedBy, rows.Err()
}

// ModuleDeleteHandler deletes a module by id (admin only)
func ModuleDeleteHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, db) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		idStr := r.URL.Query().Get("id")
		id, err := strconv.Atoi(idStr)
		if err != nil || id <= 0 {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte("Invalid module id"))
			return
		}
		// Fetch the module info before deletion
		var modName, modVersion string
		err = db.QueryRow(`SELECT name, version FROM modules WHERE id = ?`, id).Scan(&modName, &modVersion)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("DB error: unable to fetch module info"))
			return
		}
		if usedBy, err := findConfigsUsingModule(db, modName, modVersion); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("DB error: unable to check configuration dependencies"))
			return
		} else if len(usedBy) > 0 {
			http.Error(w, fmt.Sprintf("Cannot delete module %s v%s: still required by configuration(s): %s", modName, modVersion, strings.Join(usedBy, ", ")), http.StatusConflict)
			return
		}
		_, err = db.Exec(`DELETE FROM modules WHERE id = ?`, id)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("DB error"))
			return
		}
		// Audit deletion
		driverName := config.Current.Database.Driver
		user := currentUserEmail(r, db)
		if r.Context().Value("userId") != nil {
			_ = store.InsertAudit(db, driverName, user, "delete", "module", fmt.Sprintf("Deleted module: %s v%s", modName, modVersion), "")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Module deleted"))
	}
}
