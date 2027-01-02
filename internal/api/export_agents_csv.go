package api

import (
	"database/sql"
	"encoding/csv"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// ExportAgentsCSVHandler exports the agents (nodes) list as a CSV file.
//
//	GET /api/v1/agents/export
//
// It mirrors the filters of GetAgentsHandler (deleted=true for the trash,
// node_name, has_error_last_report, tag=key:value) so the exported dataset
// matches what the user sees in the Nodes page. A UTF-8 BOM is prepended so
// Excel opens the file with the correct encoding.
func ExportAgentsCSVHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		database := dbConn

		// Node export is reserved for administrators (see doc/webui/nodes.md and
		// permissions.md). This check mirrors the adminOnly middleware on the route
		// and is a defensive backstop so the handler is safe even if it is ever wired
		// without the middleware.
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}

		q, args, err := buildAgentsCSVQuery(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		statuses, err := store.DeploymentStatuses(database, time.Now().UTC(), store.DefaultSilentAfter)
		if err != nil {
			slog.Error("agents CSV: deployment status", "error", err)
		}

		// #nosec G701 -- query is composed from fixed fragments plus parameterized
		// `?` placeholders (all user values travel in args); ORDER BY is a constant.
		rows, err := database.Query(q, args...)
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"agents_export.csv\"")
		// UTF-8 BOM for Excel.
		w.Write([]byte{0xEF, 0xBB, 0xBF})

		cw := csv.NewWriter(w)
		defer cw.Flush()
		writeAgentsCSVHeader(cw)
		writeAgentsCSVRows(cw, rows, statuses)
	}
}

// buildAgentsCSVQuery builds the SELECT that mirrors the GetAgentsHandler filters
// (deleted=true for the trash, node_name, has_error_last_report, stale,
// cert_at_risk and tag=key:value) so the exported dataset matches the Nodes page.
func buildAgentsCSVQuery(r *http.Request) (string, []interface{}, error) {
	q := `SELECT node_name, agent_id, lcm_version, registration_type, state, config_apply_state, config_apply_checked_at, registered_at, last_communication, certificate_notafter, needs_recompile, deleted_at, deleted_by FROM agents WHERE 1=1`
	args := []interface{}{}

	if nodeName := strings.TrimSpace(r.URL.Query().Get("node_name")); nodeName != "" {
		q += " AND node_name = ?"
		args = append(args, nodeName)
	}

	// Trash filter: ?deleted=true lists deleted nodes, otherwise active ones.
	if r.URL.Query().Get("deleted") == "true" {
		q += " AND deleted_at IS NOT NULL"
	} else {
		q += " AND deleted_at IS NULL"
	}

	switch r.URL.Query().Get("has_error_last_report") {
	case "true":
		q += " AND has_error_last_report = 1"
	case "false":
		q += " AND has_error_last_report = 0"
	}

	// "Silent nodes" filter: last communication too old.
	if r.URL.Query().Get("stale") == "true" {
		staleDays, _ := strconv.Atoi(r.URL.Query().Get("stale_days"))
		cutoff := staleCutoff(staleDays)
		if store.IsMSSQL(config.Current.Database.Driver) {
			q += " AND (last_communication IS NULL OR last_communication < ?)"
			args = append(args, cutoff)
		} else {
			q += " AND COALESCE(julianday(COALESCE(last_communication, '')), 0) < julianday(?)"
			args = append(args, cutoff.Format("2006-01-02 15:04:05"))
		}
	}

	// Deployment-status filter (2.0.0-rc3): ?config_apply_state=applied|pending|
	// failed|unknown, and ?config_apply_state=not_applied matches everything that
	// is not currently applied. Mirrors the Nodes page filter.
	switch r.URL.Query().Get("config_apply_state") {
	case "applied", "pending", "failed", "unknown":
		q += " AND config_apply_state = ?"
		args = append(args, r.URL.Query().Get("config_apply_state"))
	case "not_applied":
		q += " AND config_apply_state <> 'applied'"
	}

	// "At-risk certificates" filter: expired or expiring within X days.
	if r.URL.Query().Get("cert_at_risk") == "true" {
		days, _ := strconv.Atoi(r.URL.Query().Get("cert_expiring_days"))
		clause, cutoff := certAtRiskClause(config.Current.Database.Driver, days)
		q += clause
		args = append(args, cutoff)
	}

	for _, rawTag := range r.URL.Query()["tag"] {
		tagKey, tagValue, found := strings.Cut(rawTag, ":")
		if !found || tagKey == "" || tagValue == "" {
			return "", nil, fmt.Errorf("Invalid tag filter, expected tag=key:value")
		}
		q += " AND EXISTS (SELECT 1 FROM agent_tags at WHERE at.agent_id = agents.agent_id AND at.tag_key = ? AND at.tag_value = ?)"
		args = append(args, tagKey, tagValue)
	}

	q += " ORDER BY node_name ASC"
	return q, args, nil
}

// writeAgentsCSVHeader writes the CSV column header row.
func writeAgentsCSVHeader(cw *csv.Writer) {
	_ = cw.Write([]string{
		"node_name",
		"agent_id",
		"lcm_version",
		"registration_type",
		"state",
		"config_apply_state",
		"config_apply_checked_at",
		"deployment_status",
		"deployment_reason",
		"last_report_status",
		"last_report_at",
		"registered_at",
		"last_communication",
		"certificate_notafter",
		"needs_recompile",
		"deleted_at",
		"deleted_by",
	})
}

// writeAgentsCSVRows streams the scanned agents as CSV rows, neutralizing any
// spreadsheet-formula-leading character in every database-derived cell.
func writeAgentsCSVRows(cw *csv.Writer, rows *sql.Rows, statuses map[string]store.DeploymentInfo) {
	for rows.Next() {
		var nodeName, agentID string
		var lcmVersion, registrationType, state, configApplyState, configApplyCheckedAt, registeredAt, lastComm, certNotAfter, deletedAt, deletedBy *string
		var needsRecompile bool
		if err := rows.Scan(&nodeName, &agentID, &lcmVersion, &registrationType, &state, &configApplyState, &configApplyCheckedAt, &registeredAt, &lastComm, &certNotAfter, &needsRecompile, &deletedAt, &deletedBy); err != nil {
			slog.Error(fmt.Sprintf("[CSV][AGENTS] row skipped, scan error: %v", err))
			continue
		}
		_ = cw.Write([]string{
			neutralCSVFormula(nodeName),
			neutralCSVFormula(agentID),
			neutralCSVFormula(deref(lcmVersion)),
			neutralCSVFormula(deref(registrationType)),
			neutralCSVFormula(deref(state)),
			neutralCSVFormula(deref(configApplyState)),
			neutralCSVFormula(deref(configApplyCheckedAt)),
			statuses[agentID].Status,
			neutralCSVFormula(statuses[agentID].Reason),
			neutralCSVFormula(statuses[agentID].LastReportStatus),
			statuses[agentID].LastReportAt,
			neutralCSVFormula(deref(registeredAt)),
			neutralCSVFormula(deref(lastComm)),
			neutralCSVFormula(deref(certNotAfter)),
			strconv.FormatBool(needsRecompile),
			neutralCSVFormula(deref(deletedAt)),
			neutralCSVFormula(deref(deletedBy)),
		})
	}
}

// neutralCSVFormula neutralizes spreadsheet formula injection in a CSV cell that
// holds a value drawn from the database (e.g. a node-supplied node_name). A cell
// beginning with =, +, -, @, or a tab/newline character can be executed as a
// spreadsheet formula (or break out of its cell) when the exported file is
// opened, so we prefix it with a single quote to force text mode.
func neutralCSVFormula(s string) string {
	if s == "" {
		return s
	}
	if neutralCSVDangerousStart(s[0]) {
		return "'" + s
	}
	return s
}

func neutralCSVDangerousStart(c byte) bool {
	switch c {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return true
	}
	return false
}

// deref returns the pointed value, or an empty string when the pointer is nil.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
