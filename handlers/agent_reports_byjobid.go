package handlers

import (
	"encoding/json"
	"net/http"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"log"
)

// AgentReportsByJobIdHandler returns a specific report of an agent by JobId
func AgentReportsByJobIdHandler(w http.ResponseWriter, r *http.Request) {
	agentId := r.PathValue("id")
	jobId := r.PathValue("jobid")
	if agentId == "" || jobId == "" {
		http.Error(w, "Missing AgentId or JobId", http.StatusBadRequest)
		return
	}
	database := db.Shared()

	var query string
	switch global.AppConfig.Database.Driver {
	case "sqlite":
		query = `SELECT raw_json FROM reports WHERE agent_id = ? AND job_id = ? ORDER BY created_at DESC LIMIT 1`
	case "mssql":
		query = `SELECT TOP 1 raw_json FROM reports WHERE agent_id = ? AND job_id = ? ORDER BY created_at DESC`
	default:
		query = `SELECT raw_json FROM reports WHERE agent_id = ? AND job_id = ? ORDER BY created_at DESC`
	}
	row := database.QueryRow(query, agentId, jobId)
	var raw string
	err := row.Scan(&raw)
	if err != nil {
		http.Error(w, "No report found", http.StatusNotFound)
		return
	}
	var report schema.DscReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		log.Printf("[API][REPORTS] Error parsing JSON: %v", err)
		http.Error(w, "Error parsing JSON", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}
