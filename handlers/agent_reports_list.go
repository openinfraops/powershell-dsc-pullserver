package handlers

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// AgentReportsListHandler returns the list of reports of an agent
func AgentReportsListHandler(w http.ResponseWriter, r *http.Request) {
	agentId := r.PathValue("id")
	if agentId == "" {
		http.Error(w, "Missing agent ID", http.StatusBadRequest)
		return
	}
	database := db.Shared()

	// Retrieves the operationType and mofApplied filters if present
	opType := r.URL.Query().Get("operationtype")
	mofApplied := r.URL.Query().Get("mofapplied")
	var rows *sql.Rows
	var debugMsg string
	query := `SELECT id, job_id, created_at, status, reboot_requested, errors, status_data FROM reports WHERE agent_id = ?`
	params := []interface{}{agentId}
	if opType != "" {
		opTypeLower := strings.ToLower(opType)
		query += " AND LOWER(operation_type) = ?"
		params = append(params, opTypeLower)
		debugMsg = "operationType filter: '" + opTypeLower + "'"
	} else {
		debugMsg = "No operationType filter"
	}
	if mofApplied != "" {
		query += " AND mof_applied = ?"
		params = append(params, mofApplied)
		debugMsg += ", mof_applied=" + mofApplied
	}
	query += " ORDER BY created_at DESC"
	rows, err := database.Query(query, params...)
	if err != nil {
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	reports := []schema.ReportSummary{}
	count := 0
	for rows.Next() {
		var rep schema.ReportSummary
		var rebootRequested sql.NullString
		var errorsRaw, statusDataRaw sql.NullString
		if err := rows.Scan(&rep.ID, &rep.JobId, &rep.CreatedAt, &rep.Status, &rebootRequested, &errorsRaw, &statusDataRaw); err != nil {
			// A NULL in a nullable column must not silently drop the report.
			log.Printf("[REPORTS-LIST] scan error (skipping report): %v", err)
			continue
		}
		if rebootRequested.Valid {
			rep.RebootRequested = schema.ParseBoolFlexible(rebootRequested.String)
		}
		// Hide only reports whose errors are pure generic placeholders (e.g.
		// DSCEngine / "Unknown", ErrorCode 0): they carry no actionable detail.
		// Reports WITHOUT any error (routine consistency checks) and reports
		// carrying a real failure message both stay visible.
		if isNoiseOnlyReport(errorsRaw, statusDataRaw) {
			continue
		}
		reports = append(reports, rep)
		count++
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Debug-OperationType", debugMsg+" | Results: "+strconv.Itoa(count))
	_ = json.NewEncoder(w).Encode(reports)
}

// isNoiseOnlyReport reports whether a stored report declares errors but none of
// them is actionable — i.e. the Errors array is non-empty yet every message is a
// generic placeholder ("Unknown", "NULL", "Error", ...). Clean reports with no
// errors, and reports with a real failure, are not noise and are kept visible.
func isNoiseOnlyReport(errorsRaw, statusDataRaw sql.NullString) bool {
	var errs []string
	if errorsRaw.Valid && errorsRaw.String != "" {
		_ = json.Unmarshal([]byte(errorsRaw.String), &errs)
	}
	// No report-level error: not a noise report (e.g. a routine consistency check).
	if len(errs) == 0 {
		return false
	}
	var sds []string
	if statusDataRaw.Valid && statusDataRaw.String != "" {
		_ = json.Unmarshal([]byte(statusDataRaw.String), &sds)
	}
	// Errors are present but none is meaningful => noise-only.
	return len(schema.ExtractReportErrorParts(errs, sds)) == 0
}
