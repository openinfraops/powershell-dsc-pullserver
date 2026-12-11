package handlers

import (
	"database/sql"
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"net/http"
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
	query := `SELECT id, job_id, created_at, status, reboot_requested FROM reports WHERE agent_id = ?`
	// Hide routine consistency checks (mof_applied = 0 AND no errors): they carry
	// no status/outcome and flood the view every ~30s. Failures also have
	// mof_applied = 0 but carry errors, so they remain visible; any report that
	// applied a MOF (mof_applied = 1) or carries a status stays visible too.
	query += ` AND NOT (mof_applied = 0 AND (errors IS NULL OR LTRIM(RTRIM(errors)) = '' OR LTRIM(RTRIM(errors)) = '[]'))`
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
		if err := rows.Scan(&rep.ID, &rep.JobId, &rep.CreatedAt, &rep.Status, &rebootRequested); err == nil {
			rep.RebootRequested = schema.ParseBoolFlexible(rebootRequested)
			reports = append(reports, rep)
			count++
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Debug-OperationType", debugMsg+" | Results: "+string(rune(count)))
	_ = json.NewEncoder(w).Encode(reports)
}
