package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// POST /api/v1/configuration_models
func CreateConfigurationModelHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, dbConn) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		name, mofBytes, ok := readConfigurationUpload(w, r)
		if !ok {
			return
		}
		uploadedBy, ok := configurationAuthor(w, r, dbConn)
		if !ok {
			return
		}
		created, err := store.CreateConfigurationModel(dbConn, &schema.ConfigurationModel{
			Name: name, OriginalName: &name, UploadedBy: uploadedBy, MofFile: mofBytes,
		})
		if err != nil {
			logs.Errorf("Error creating configuration_model: %s", err.Error())
			http.Error(w, "Creation error", http.StatusInternalServerError)
			return
		}
		if !created {
			writeIdenticalConfigurationResponse(w)
			return
		}
		auditConfigurationModelCreate(dbConn, name, uploadedBy, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		markConfigurationAgentsPendingApply(dbConn, name)
		w.WriteHeader(http.StatusCreated)
	}
}

// readConfigurationUpload reads and validates the MOF upload multipart form,
// returning the derived configuration name and the file bytes. It writes the
// refusal response and returns ok=false on any failure.
func readConfigurationUpload(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	// Bound the size of the MOF upload multipart body.
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadRequestBody)
	file, header, err := r.FormFile("mof_file")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("Missing MOF file"))
		return "", nil, false
	}
	defer file.Close()
	// Check the .mof extension
	filename := strings.ToLower(header.Filename)
	slog.Info(fmt.Sprintf("[REGISTER][CONFIG] Uploading configuration model: %s", filename))
	if len(filename) < 5 || filename[len(filename)-4:] != ".mof" {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("The file must be in .mof format"))
		return "", nil, false
	}
	// Compute the model name (file name without .mof)
	name := strings.ToLower(filename[:len(filename)-4])
	slog.Info(fmt.Sprintf("[REGISTER][CONFIG] Base name extracted: %s", name))
	mofBytes, err := ioutil.ReadAll(file)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return "", nil, false
	}
	if !isCompiledConfiguration(mofBytes) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(invalidMOFMessage))
		return "", nil, false
	}
	return name, mofBytes, true
}

// writeIdenticalConfigurationResponse writes the 200 "no update" body when the
// uploaded MOF matches the current version.
func writeIdenticalConfigurationResponse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"info": "Configuration identical to current version, no update performed."})
}

// configurationAuthor returns the e-mail of the user who sends a configuration. It answers 500
// and returns false when it cannot be read: nothing is changed.
func configurationAuthor(w http.ResponseWriter, r *http.Request, dbConn *sql.DB) (string, bool) {
	author := currentUserEmail(r, dbConn)
	if author == "" {
		logs.Errorf("[CONFIG] the author of the request could not be read")
		http.Error(w, "The author could not be read: nothing was changed", http.StatusInternalServerError)
	}
	return author, author != ""
}

// auditConfigurationModelCreate writes the configuration creation audit entry.
func auditConfigurationModelCreate(database *sql.DB, name, uploadedBy, ip string) {
	driverName := config.Current.Database.Driver
	_ = store.InsertAudit(database, driverName, uploadedBy, "create", "configuration_model", "Created configuration: "+name, ip)
}

// markConfigurationAgentsPendingApply moves the agents linked to this
// configuration to pending_apply. Pre-enrolled nodes (waiting_for_registration /
// pending_enroll legacy) stay in pre-enrollment: they only move to pending_apply
// upon their actual registration.
func markConfigurationAgentsPendingApply(database *sql.DB, name string) {
	res, err := database.Exec("UPDATE agents SET state = 'pending_apply', config_apply_state = 'pending', config_apply_checked_at = ? WHERE agent_id IN (SELECT agent_id FROM agent_configurations WHERE configuration_name = ?) AND LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll','pending_reregistration')", store.NowValue(config.Current.Database.Driver), name)
	if err != nil {
		logs.Errorf("Error updating agents pending_apply: %s", err.Error())
		return
	}
	if n, err := res.RowsAffected(); err == nil {
		logs.Infof("New configuration uploaded, impacted nodes: %d", n)
	}
}

// GET /api/v1/configuration_models/{id}
func GetConfigurationModelHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract id from URL path: /api/v1/configuration_models/{id}
		parts := strings.Split(r.URL.Path, "/")
		idStr := parts[len(parts)-1]
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cm, err := store.GetConfigurationModel(dbConn, id)
		if errors.Is(err, sql.ErrNoRows) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil {
			// Not a 404: a script would take the version for a deleted one, and skip it.
			internalError(w, r, "configuration_model: read", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(cm)
	}
}

// PUT /api/v1/configuration_models/{id}
func UpdateConfigurationModelHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract id from URL path: /api/v1/configuration_models/{id}
		parts := strings.Split(r.URL.Path, "/")
		idStr := parts[len(parts)-1]
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !auth.IsAdmin(r, dbConn) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		// Bound the size of the MOF upload multipart body.
		r.Body = http.MaxBytesReader(w, r.Body, maxUploadRequestBody)
		mofBytes, ok := readUpdatedMOF(w, r)
		if !ok {
			return
		}
		// The author is the authenticated user. The field uploaded_by is ignored.
		uploadedBy, ok := configurationAuthor(w, r, dbConn)
		if !ok {
			return
		}
		res, err := store.UpdateConfigurationModel(dbConn, &schema.ConfigurationModel{
			ID:         id,
			Name:       r.FormValue("name"),
			UploadedBy: uploadedBy,
			MofFile:    mofBytes,
		})
		switch {
		case errors.Is(err, store.ErrConfigurationNotFound):
			http.Error(w, "Configuration not found", http.StatusNotFound)
			return
		case errors.Is(err, store.ErrConfigurationNotCurrent), errors.Is(err, store.ErrConfigurationNameTaken):
			http.Error(w, "Not updated: "+err.Error(), http.StatusConflict)
			return
		case err != nil:
			logs.Errorf("[CONFIG][UPDATE] configuration %d: %v", id, err)
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}
		if !res.Changed {
			writeIdenticalConfigurationResponse(w)
			return
		}
		before := ""
		if res.ArchivedID > 0 {
			before = strconv.FormatInt(res.ArchivedID, 10)
		}
		_ = store.InsertAuditBeforeAfter(dbConn, config.Current.Database.Driver, uploadedBy, "update", "configuration_model",
			"Updated configuration: "+res.Name, before, strconv.FormatInt(id, 10),
			auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		// A new name alone gives nothing to apply: a node in failure stays in failure.
		if res.ArchivedID > 0 {
			markConfigurationAgentsPendingApply(dbConn, res.Name)
		}
		w.WriteHeader(http.StatusOK)
	}
}

// readUpdatedMOF reads the field mof_file of an update. It writes the refusal and
// returns ok=false when the file is missing or is not a compiled configuration.
func readUpdatedMOF(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	file, _, err := r.FormFile("mof_file")
	if err != nil {
		http.Error(w, "Missing MOF file", http.StatusBadRequest)
		return nil, false
	}
	defer file.Close()
	mofBytes, err := ioutil.ReadAll(file)
	if err != nil {
		http.Error(w, "Cannot read the MOF file", http.StatusInternalServerError)
		return nil, false
	}
	if !isCompiledConfiguration(mofBytes) {
		http.Error(w, invalidMOFMessage, http.StatusBadRequest)
		return nil, false
	}
	return mofBytes, true
}

const invalidMOFMessage = "Invalid MOF file: expected compiled configuration with OMI_ConfigurationDocument"

// isCompiledConfiguration tells whether the file is a compiled configuration, in
// UTF-8 or UTF-16.
func isCompiledConfiguration(mofBytes []byte) bool {
	return strings.Contains(strings.ToLower(decodeMOFText(mofBytes)), "omi_configurationdocument")
}

// DELETE /api/v1/configuration_models/{id}
func DeleteConfigurationModelHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(r, dbConn) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		// Get the id either from the path or from a parameter
		var idStr string
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) > 0 {
			idStr = parts[len(parts)-1]
		}
		if idStr == "" || idStr == "configuration_models" {
			idStr = r.URL.Query().Get("id")
		}
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte("Invalid configuration id"))
			return
		}
		// Get the configuration name
		var configName string
		err = dbConn.QueryRow("SELECT name FROM configuration_model WHERE id = ?", id).Scan(&configName)
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Configuration not found", http.StatusNotFound)
			return
		}
		if err != nil {
			internalError(w, r, "configuration_model: read the name before the deletion", err)
			return
		}
		err = store.DeleteConfigurationModel(dbConn, id)
		if errors.Is(err, store.ErrConfigurationInUse) {
			http.Error(w, "This configuration is in use and cannot be deleted.", http.StatusForbidden)
			return
		}
		if err != nil {
			logs.Errorf("[CONFIG][DELETE] configuration %d: %v", id, err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		// Audit deletion
		driverName := config.Current.Database.Driver
		// Get the user
		user := currentUserEmail(r, dbConn)
		_ = store.InsertAudit(dbConn, driverName, user, "delete", "configuration_model", "Deleted configuration: "+configName, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusOK)
	}
}

// GET /api/v1/configuration_models/{id}/detail
func GetConfigurationModelDetailHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract name from URL path: /api/v1/configuration_models/{name}/detail
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) < 5 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		name := parts[len(parts)-2]

		// Get the current config by name
		// MSSQL: uses TOP 1, SQLite: uses LIMIT 1
		query := ""
		if store.IsMSSQL(config.Current.Database.Driver) {
			query = `SELECT TOP 1 id, name, original_name, previous_id, upload_date, uploaded_by, mof_file, last_usage FROM configuration_model WHERE name = ? ORDER BY upload_date DESC`
		} else {
			query = `SELECT id, name, original_name, previous_id, upload_date, uploaded_by, mof_file, last_usage FROM configuration_model WHERE name = ? ORDER BY upload_date DESC LIMIT 1`
		}
		row := dbConn.QueryRow(query, name)
		var cm schema.ConfigurationModel
		var origName sql.NullString
		var prevID sql.NullInt64
		var uploadDate string
		var lastUsage sql.NullTime
		err := row.Scan(&cm.ID, &cm.Name, &origName, &prevID, &uploadDate, &cm.UploadedBy, &cm.MofFile, &lastUsage)
		if err != nil {
			slog.Warn(fmt.Sprintf("[CONFIG DETAIL] Configuration '%s' not found: %v", name, err))
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if origName.Valid {
			cm.OriginalName = &origName.String
		}
		if prevID.Valid {
			v := prevID.Int64
			cm.PreviousID = &v
		}

		cm.UploadDate = utils.ParseTimeFlexible(uploadDate)
		if lastUsage.Valid {
			t := lastUsage.Time
			cm.LastUsage = &t
		} else {
			cm.LastUsage = nil
		}
		// Version history (same original_name)
		var versions []schema.ConfigurationModel
		if cm.OriginalName != nil {
			rows, err := dbConn.Query(`SELECT id, name, original_name, previous_id, upload_date, uploaded_by, mof_file, last_usage FROM configuration_model WHERE original_name = ? ORDER BY upload_date DESC`, *cm.OriginalName)
			if err == nil {
				defer rows.Close()
				for rows.Next() {
					var v schema.ConfigurationModel
					var origName sql.NullString
					var prevID sql.NullInt64
					var uploadDate string
					var lastUsage sql.NullTime
					err := rows.Scan(&v.ID, &v.Name, &origName, &prevID, &uploadDate, &v.UploadedBy, &v.MofFile, &lastUsage)
					if err == nil {
						if origName.Valid {
							v.OriginalName = &origName.String
						}
						if prevID.Valid {
							vv := prevID.Int64
							v.PreviousID = &vv
						}
						v.UploadDate = utils.ParseTimeFlexible(uploadDate)
						if lastUsage.Valid {
							t := lastUsage.Time
							v.LastUsage = &t
						}
						versions = append(versions, v)
					}
				}
			}
		}
		// Extract modules/dependencies from the MOF content (UTF-8/UTF-16)
		modules := parseModulesFromMOFBytes(cm.MofFile)

		// Add the nodes linked to the configuration (agents)
		linkedNodes := []map[string]interface{}{}
		rows, err := dbConn.Query(`SELECT a.agent_id, a.node_name, a.state, a.last_communication FROM agents a INNER JOIN agent_configurations ac ON a.agent_id = ac.agent_id WHERE ac.configuration_name = ?`, cm.Name)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var agentID, nodeName, state, lastComm string
				if err := rows.Scan(&agentID, &nodeName, &state, &lastComm); err == nil {
					linkedNodes = append(linkedNodes, map[string]interface{}{
						"agent_id":           agentID,
						"node_name":          nodeName,
						"state":              state,
						"last_communication": lastComm,
					})
				}
			}
		}

		resp := map[string]interface{}{
			"id":           cm.ID,
			"name":         cm.Name,
			"uploaded_by":  cm.UploadedBy,
			"upload_date":  cm.UploadDate,
			"last_usage":   cm.LastUsage,
			"versions":     versions,
			"modules":      modules,
			"linked_nodes": linkedNodes,
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}
}

// GET /api/v1/configuration_models/{id}/download
func DownloadConfigurationModelHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract id from URL path: /api/v1/configuration_models/{id}/download
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) < 5 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		idStr := parts[len(parts)-2]
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cm, err := store.GetConfigurationModel(dbConn, id)
		if err != nil || cm.MofFile == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.mof\"", sanitizeDownloadFilename(cm.Name)))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// SAST (Aikido #nosec): the XSS flagged on w.Write below is NOT applicable.
		// The stored MOF blob is served as a non-rendered binary attachment: the
		// Content-Type is application/octet-stream, X-Content-Type-Options is
		// nosniff and the Content-Disposition forces a download, so a browser never
		// parses the bytes as HTML and no injected script can execute. Using
		// html/template here would corrupt the MOF payload. The no-XSS guarantee
		// (headers + byte-for-byte body) is asserted in
		// handlers/configuration_model_download_test.go. Kept as documentational
		// suppression; see Aikido.
		// nosec
		w.Write(cm.MofFile)
	}
}

// sanitizeDownloadFilename strips characters that are unsafe inside a quoted
// HTTP Content-Disposition filename: line breaks and other control characters
// (which would enable header/response splitting), quotes, backslashes and path
// separators. It falls back to a safe default when nothing usable remains.
func sanitizeDownloadFilename(name string) string {
	if name == "" {
		return "configuration"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '"' || r == '\\' || r == '/' || r < 0x20:
			// drop unsafe characters
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "configuration"
	}
	return b.String()
}
