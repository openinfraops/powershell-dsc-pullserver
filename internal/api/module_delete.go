package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// findConfigsUsingModule returns the names of current configurations whose MOF
// needs this module: see mofNeedsModule.
func findConfigsUsingModule(db *sql.DB, modName, modVersion string) ([]string, error) {
	names, err := currentConfigurations(db)
	if err != nil {
		return nil, err
	}
	var usedBy []string
	for id, name := range names {
		var mofBytes []byte
		found, err := store.QueryOptional(db.QueryRow(`SELECT mof_file FROM configuration_model WHERE id = ?`, id), &mofBytes)
		if err != nil {
			return nil, err
		}
		if found && mofNeedsModule(mofBytes, modName, modVersion) {
			usedBy = append(usedBy, name)
		}
	}
	sort.Strings(usedBy)
	return usedBy, nil
}

// currentConfigurations returns the id and the name of the configurations that are not
// an old version. The name can differ from original_name: before 2.0.1, an update that
// changed the name left original_name as it was.
func currentConfigurations(db *sql.DB) (map[int64]string, error) {
	rows, err := db.Query(`SELECT id, name, COALESCE(original_name, '') FROM configuration_model`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[int64]string{}
	for rows.Next() {
		var id int64
		var name, base string
		if err := rows.Scan(&id, &name, &base); err != nil {
			return nil, err
		}
		if !store.IsOldVersionName(name, base) {
			names[id] = name
		}
	}
	return names, rows.Err()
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
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Module not found", http.StatusNotFound)
			return
		}
		if err != nil {
			internalError(w, r, "module_delete: read the module", err)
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
			_ = store.InsertAudit(db, driverName, user, "delete", "module", fmt.Sprintf("Deleted module: %s v%s", modName, modVersion), auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Module deleted"))
	}
}
