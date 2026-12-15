package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/utils"
	"io/ioutil"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// POST /api/v1/configuration_models
func CreateConfigurationModelHandler(w http.ResponseWriter, r *http.Request) {
	dbConn := db.Shared()
	if !auth.IsAdmin(r, dbConn) {
		http.Error(w, "Forbidden: admin only", http.StatusForbidden)
		return
	}
	// Bound the size of the MOF upload multipart body.
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadRequestBody)
	file, header, err := r.FormFile("mof_file")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("Missing MOF file"))
		return
	}
	defer file.Close()
	// Check the .mof extension
	filename := strings.ToLower(header.Filename)
	log.Printf("[REGISTER][CONFIG] Uploading configuration model: %s", filename)
	if len(filename) < 5 || filename[len(filename)-4:] != ".mof" {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("The file must be in .mof format"))
		return
	}
	// Compute the model name (file name without .mof)
	name := strings.ToLower(filename[:len(filename)-4])
	log.Printf("[REGISTER][CONFIG] Base name extracted: %s", name)
	mofBytes, err := ioutil.ReadAll(file)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// 1. Fetch the configuration with the same name (if any), rename its "name" field to the "versioned" name, and store this configuration's ID in a variable
	var previousID *int64 = nil
	var existingId int64
	var existingDate string
	var originalName sql.NullString
	var existingMof []byte
	err = dbConn.QueryRow(`SELECT id, upload_date, original_name, mof_file FROM configuration_model WHERE name = ?`, name).Scan(&existingId, &existingDate, &originalName, &existingMof)
	var newName string
	if err == nil && existingId > 0 {
		// Content check: if the file is identical to the current version, return 200 OK with a message
		if string(existingMof) == string(mofBytes) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]string{"info": "Configuration identical to current version, no update performed."})
			return
		}
		safeDate := existingDate
		safeDate = strings.ReplaceAll(safeDate, ":", "")
		safeDate = strings.ReplaceAll(safeDate, "-", "")
		safeDate = strings.ReplaceAll(safeDate, " ", "_")
		newName = name + "-" + safeDate
		_, errUpdate := dbConn.Exec("UPDATE configuration_model SET name = ? WHERE id = ?", newName, existingId)
		if errUpdate != nil {
			logs.WriteLogFile("[ERROR] Error updating configuration_model versioning: " + errUpdate.Error())
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("Versioning error"))
			return
		}
		previousID = &existingId
	}

	// 2. Attempt to create the configuration, and if needed indicate the ID of the previous configuration (the one modified earlier) in the field reserved for that
	// Actor identity: resolve from the request context (JWT subject or
	// API-token user id). For uploads authenticated via a bearer JWT (API
	// integration) the context is not populated, so fall back to the
	// Authorization header.
	uploadedBy := currentUserEmail(r, dbConn)
	if uploadedBy == "" {
		if authHeader := r.Header.Get("Authorization"); len(authHeader) > 7 {
			tokenStr := authHeader[7:]
			secretValue := auth.ResolveJWTSecret(global.AppConfig)
			if secretValue == "" {
				w.WriteHeader(http.StatusInternalServerError)
				w.Write([]byte("Missing shared_secret"))
				return
			}
			secret := []byte(secretValue)
			token, _ := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) { return secret, nil })
			if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
				if sub, ok := claims["sub"].(string); ok {
					uploadedBy = sub
				}
			}
		}
	}

	cm := &schema.ConfigurationModel{
		Name:         name,
		OriginalName: &name,
		UploadedBy:   uploadedBy,
		MofFile:      mofBytes,
		PreviousID:   previousID,
	}
	err = db.CreateConfigurationModel(dbConn, cm)

	// 3. If the creation step fails, restore the previous configuration's name (from versioned to non-versioned) and return the operation as failed (and log the reason in ERROR)
	if err != nil {
		if previousID != nil {
			_, _ = dbConn.Exec("UPDATE configuration_model SET name = ? WHERE id = ?", name, *previousID)
		}
		logs.WriteLogFile("[ERROR] Error creating configuration_model: " + err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("Creation error"))
		return
	}

	// Audit creation
	driverName := global.AppConfig.Database.Driver
	_ = db.InsertAudit(dbConn, driverName, uploadedBy, "create", "configuration_model", "Created configuration: "+name, "")

	// Update the status of the agents linked to this configuration. Pre-enrolled
	// nodes (waiting_for_registration / pending_enroll legacy) stay in
	// pre-enrollment: they only move to pending_apply upon their actual
	// registration.
	var res sql.Result
	res, err = dbConn.Exec("UPDATE agents SET state = 'pending_apply' WHERE agent_id IN (SELECT agent_id FROM agent_configurations WHERE configuration_name = ?) AND LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll')", name)
	if err != nil {
		logs.WriteLogFile("[ERROR] Error updating agents pending_apply: " + err.Error())
	} else {
		n, _ := res.RowsAffected()
		msg := fmt.Sprintf("[INFO] New configuration uploaded, impacted nodes: %d", n)
		logs.WriteLogFile(msg)
	}
	w.WriteHeader(http.StatusCreated)
}

// GET /api/v1/configuration_models/{id}
func GetConfigurationModelHandler(w http.ResponseWriter, r *http.Request) {
	dbConn := db.Shared()
	// Extract id from URL path: /api/v1/configuration_models/{id}
	parts := strings.Split(r.URL.Path, "/")
	idStr := parts[len(parts)-1]
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	cm, err := db.GetConfigurationModel(dbConn, id)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(cm)
}

// GET /api/v1/configuration_models
func ListConfigurationModelsHandler(w http.ResponseWriter, r *http.Request) {
	// DataTable serverSide mode: the browser sends the draw parameter.
	// We then delegate to the paginated/sorted/search handler.
	if r.URL.Query().Get("draw") != "" {
		ListConfigurationModelsDataTableHandler(w, r)
		return
	}

	dbConn := db.Shared()

	// Support the ?count=1 option
	if r.URL.Query().Get("count") == "1" {
		row := dbConn.QueryRow("SELECT COUNT(*) FROM configuration_model")
		var count int
		if err := row.Scan(&count); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]int{"count": count})
		return
	}

	// Support the ?current=1 option to return only the latest version of each configuration (original_name = name)
	if r.URL.Query().Get("current") == "1" {
		query := `SELECT id, name, original_name, previous_id, upload_date, uploaded_by, mof_file, last_usage FROM configuration_model WHERE original_name = name`
		rows, err := dbConn.Query(query)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		var list []schema.ConfigurationModel
		for rows.Next() {
			var cm schema.ConfigurationModel
			var origName sql.NullString
			var prevID sql.NullInt64
			var lastUsage sql.NullTime
			err := rows.Scan(&cm.ID, &cm.Name, &origName, &prevID, &cm.UploadDate, &cm.UploadedBy, &cm.MofFile, &lastUsage)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if origName.Valid {
				cm.OriginalName = &origName.String
			}
			if prevID.Valid {
				v := prevID.Int64
				cm.PreviousID = &v
			}
			if lastUsage.Valid {
				t := lastUsage.Time
				cm.LastUsage = &t
			} else {
				cm.LastUsage = nil
			}
			list = append(list, cm)
		}
		w.Header().Set("Content-Type", "application/json")
		if list == nil {
			list = make([]schema.ConfigurationModel, 0)
		}
		json.NewEncoder(w).Encode(list)
		return
	}

	// Otherwise, normal behavior (all versions)
	list, err := db.ListConfigurationModels(dbConn)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if list == nil {
		list = make([]schema.ConfigurationModel, 0)
	}
	json.NewEncoder(w).Encode(list)
}

// PUT /api/v1/configuration_models/{id}
func UpdateConfigurationModelHandler(w http.ResponseWriter, r *http.Request) {
	dbConn := db.Shared()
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
	name := r.FormValue("name")
	uploadedBy := r.FormValue("uploaded_by")
	file, _, err := r.FormFile("mof_file")
	var mofBytes []byte
	if err == nil {
		defer file.Close()
		mofBytes, _ = ioutil.ReadAll(file)
	}
	cm := &schema.ConfigurationModel{
		ID:         id,
		Name:       name,
		UploadedBy: uploadedBy,
		MofFile:    mofBytes,
	}
	err = db.UpdateConfigurationModel(dbConn, cm)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// DELETE /api/v1/configuration_models/{id}
func DeleteConfigurationModelHandler(w http.ResponseWriter, r *http.Request) {
	dbConn := db.Shared()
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
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("Error retrieving the configuration name."))
		return
	}
	// Check whether a node uses this configuration via the name
	var count int
	err = dbConn.QueryRow("SELECT COUNT(*) FROM agent_configurations WHERE configuration_name = ?", configName).Scan(&count)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("Error checking node associations."))
		return
	}
	if count > 0 {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("This confguration is in use and cannot be deleted."))
		return
	}
	err = db.DeleteConfigurationModel(dbConn, id)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	// Audit deletion
	driverName := global.AppConfig.Database.Driver
	// Get the user
	user := currentUserEmail(r, dbConn)
	_ = db.InsertAudit(dbConn, driverName, user, "delete", "configuration_model", "Deleted configuration: "+configName, "")
	w.WriteHeader(http.StatusOK)
}

// GET /api/v1/configuration_models/{id}/detail
func GetConfigurationModelDetailHandler(w http.ResponseWriter, r *http.Request) {
	dbConn := db.Shared()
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
	if strings.Contains(strings.ToLower(global.AppConfig.Database.Driver), "sqlserver") || strings.Contains(strings.ToLower(global.AppConfig.Database.Driver), "mssql") {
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
		log.Printf("[CONFIG DETAIL] Configuration '%s' not found: %v", name, err)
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

// GET /api/v1/configuration_models/{id}/download
func DownloadConfigurationModelHandler(w http.ResponseWriter, r *http.Request) {
	dbConn := db.Shared()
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
	cm, err := db.GetConfigurationModel(dbConn, id)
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
