package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// AgentReportsListHandler returns the list of reports of an agent
func AgentReportsListHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentId := r.PathValue("id")
		if agentId == "" {
			http.Error(w, "Missing agent ID", http.StatusBadRequest)
			return
		}
		database := dbConn

		// Retrieves the operationType and mofApplied filters if present
		opType := r.URL.Query().Get("operationtype")
		mofApplied := r.URL.Query().Get("mofapplied")
		var rows *sql.Rows
		var debugMsg string
		query := `SELECT id, job_id, created_at, status, reboot_requested FROM reports WHERE agent_id = ? AND mof_applied = 1`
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
			if err := rows.Scan(&rep.ID, &rep.JobId, &rep.CreatedAt, &rep.Status, &rebootRequested); err != nil {
				// A NULL in a nullable column must not silently drop the report.
				slog.Error(fmt.Sprintf("[REPORTS-LIST] scan error (skipping report): %v", err))
				continue
			}
			if rebootRequested.Valid {
				rep.RebootRequested = schema.ParseBoolFlexible(rebootRequested.String)
			}
			reports = append(reports, rep)
			count++
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Debug-OperationType", debugMsg+" | Results: "+strconv.Itoa(count))
		_ = json.NewEncoder(w).Encode(reports)
	}
}
