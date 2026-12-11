package handlers

import (
	"database/sql"
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"net/http"
	"strconv"
	"strings"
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
	query := `SELECT id, job_id, created_at, status, reboot_requested, mof_applied, errors, status_data FROM reports WHERE agent_id = ?`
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
		var rebootRequested string
		var mof int
		var errorsRaw, statusDataRaw sql.NullString
		if err := rows.Scan(&rep.ID, &rep.JobId, &rep.CreatedAt, &rep.Status, &rebootRequested, &mof, &errorsRaw, &statusDataRaw); err == nil {
			rep.RebootRequested = schema.ParseBoolFlexible(rebootRequested)
			// Hide routine reports (mof_applied = 0) that carry no meaningful error:
			// e.g. clean consistency checks or reports whose only errors are generic
			// placeholders ("Unknown" / "NULL" from DSCEngine). Failures carry a real
			// error message and stay visible, as do any MOF-apply reports.
			if mof == 0 && !hasMeaningfulReportErrors(errorsRaw, statusDataRaw) {
				continue
			}
			reports = append(reports, rep)
			count++
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Debug-OperationType", debugMsg+" | Results: "+strconv.Itoa(count))
	_ = json.NewEncoder(w).Encode(reports)
}

// hasMeaningfulReportErrors reports whether the stored report carries at least one
// actionable error. It reuses the error-classification noise detection so generic
// placeholder messages (e.g. "Unknown", "NULL", "Error") are not counted. The
// report-level Errors array and the per-resource failed StatusData entries are
// both inspected, mirroring how error groups are derived.
func hasMeaningfulReportErrors(errorsRaw, statusDataRaw sql.NullString) bool {
	var errs []string
	if errorsRaw.Valid && errorsRaw.String != "" {
		_ = json.Unmarshal([]byte(errorsRaw.String), &errs)
	}
	var sds []string
	if statusDataRaw.Valid && statusDataRaw.String != "" {
		_ = json.Unmarshal([]byte(statusDataRaw.String), &sds)
	}
	return len(schema.ExtractReportErrorParts(errs, sds)) > 0
}
