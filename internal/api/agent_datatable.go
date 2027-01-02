package api

import (
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// agentDTRow is the row returned to DataTable for the Nodes page (without the
// heavy/unnecessary fields for a list).
type agentDTRow struct {
	AgentID               string                `json:"agent_id"`
	NodeName              string                `json:"node_name"`
	LCMVersion            *string               `json:"lcm_version,omitempty"`
	RegistrationType      *string               `json:"registration_type,omitempty"`
	State                 *string               `json:"state,omitempty"`
	ConfigApplyState      *string               `json:"config_apply_state,omitempty"`
	ConfigApplyCheckedAt  *string               `json:"config_apply_checked_at,omitempty"`
	Deployment            *store.DeploymentInfo `json:"deployment,omitempty"`
	CertificateThumbprint *string               `json:"certificate_thumbprint,omitempty"`
	CertificateNotAfter   *string               `json:"certificate_notafter,omitempty"`
	LastCommunication     string                `json:"last_communication"`
	HasErrorLastReport    bool                  `json:"has_error_last_report"`
	NeedsRecompile        bool                  `json:"needs_recompile"`
	RebootPending         bool                  `json:"reboot_pending"`
	RebootPendingSince    *string               `json:"reboot_pending_since,omitempty"`
	RebootRequestedBy     *string               `json:"reboot_requested_by,omitempty"`
	RebootLoop            bool                  `json:"reboot_loop"`
	RebootRequestCount    int                   `json:"reboot_request_count"`
	Persistent            bool                  `json:"persistent"`
	GroupName             string                `json:"group_name"`
	DeletedAt             *string               `json:"deleted_at,omitempty"`
	DeletedBy             *string               `json:"deleted_by,omitempty"`
}

// agentDTResponse is the JSON response expected by DataTable in serverSide mode.
type agentDTResponse struct {
	Draw            int          `json:"draw"`
	RecordsTotal    int          `json:"recordsTotal"`
	RecordsFiltered int          `json:"recordsFiltered"`
	Data            []agentDTRow `json:"data"`
}

// staleCutoff returns the cutoff date for a "stale node": a node whose last
// communication is older than `days` days is considered stale.
func staleCutoff(days int) time.Time {
	if days <= 0 {
		days = 7
	}
	return time.Now().UTC().AddDate(0, 0, -days)
}

// certNotAfterExpr returns the normalized SQL expression for certificate_notafter
// (text "YYYY-MM-DD HH:MM:SS" or RFC3339 -> comparable date type). Driver-aware. On SQL
// Server the type must be datetime2: a conversion to datetime follows the language of the
// login, and in French it swaps the day and the month or gives NULL.
func certNotAfterExpr(driver string) string {
	if store.IsMSSQL(driver) {
		return "TRY_CONVERT(datetime2, REPLACE(REPLACE(certificate_notafter,'T',' '),'Z',''))"
	}
	return "julianday(REPLACE(REPLACE(certificate_notafter,'T',' '),'Z',''))"
}

// certAtRiskClause returns the WHERE clause (and its argument) to filter
// nodes whose certificate is expired or expires within `days` days (default
// 30). Nodes without a certificate are included.
func certAtRiskClause(driver string, days int) (string, interface{}) {
	if days <= 0 {
		days = 30
	}
	cutoff := time.Now().UTC().AddDate(0, 0, days)
	expr := certNotAfterExpr(driver)
	if store.IsMSSQL(driver) {
		return " AND (certificate_notafter IS NULL OR certificate_notafter = '' OR " + expr + " < ?)", cutoff
	}
	return " AND (certificate_notafter IS NULL OR certificate_notafter = '' OR " + expr + " < julianday(?))", cutoff.Format("2006-01-02 15:04:05")
}

// agentsDataTableFlow carries the request and derived state of a DataTable
// serverSide round-trip so the handler body can be decomposed into focused steps
// (F23: pure extraction, no logic change).
type agentsDataTableFlow struct {
	w               http.ResponseWriter
	r               *http.Request
	db              *sql.DB
	isMSSQL         bool
	draw            int
	start           int
	length          int
	search          string
	orderCol        string
	orderDir        string
	where           string
	args            []interface{}
	recordsTotal    int
	recordsFiltered int
	data            []agentDTRow
}

// parseParams decodes the DataTable protocol parameters (pagination, global
// search, sorting). Each is validated: length is clamped to 25..5000, start is
// non-negative, the sort column is whitelisted and the direction is asc/desc.
func (f *agentsDataTableFlow) parseParams() {
	f.draw, _ = strconv.Atoi(f.r.URL.Query().Get("draw"))
	f.start, _ = strconv.Atoi(f.r.URL.Query().Get("start"))
	f.length, _ = strconv.Atoi(f.r.URL.Query().Get("length"))
	if f.length <= 0 || f.length > 5000 {
		f.length = 25
	}
	if f.start < 0 {
		f.start = 0
	}

	f.search = strings.TrimSpace(f.r.URL.Query().Get("search[value]"))

	// Sorting: the DataTable column index (user) is validated and mapped to a
	// fixed SQL column, never concatenating the user value into the query
	// (ORDER BY). The sort direction is limited to 'asc'/'desc'.
	orderColIdx, _ := strconv.Atoi(f.r.URL.Query().Get("order[0][column]"))
	f.orderCol = "node_name"
	switch orderColIdx {
	case 2:
		f.orderCol = "last_communication"
	case 3:
		f.orderCol = "certificate_thumbprint"
	case 4:
		f.orderCol = "state"
	case 5:
		f.orderCol = "config_apply_state"
	case 7:
		f.orderCol = "certificate_notafter"
	case 8:
		f.orderCol = "agent_id"
	}
	f.orderDir = "asc"
	if f.r.URL.Query().Get("order[0][dir]") == "desc" {
		f.orderDir = "desc"
	}
}

// addApplyStateFilter handles ?config_apply_state=applied|pending|failed|unknown,
// and not_applied for any state other than applied.
func (f *agentsDataTableFlow) addApplyStateFilter() {
	switch cas := strings.TrimSpace(f.r.URL.Query().Get("config_apply_state")); cas {
	case "applied", "pending", "failed", "unknown":
		f.where += " AND config_apply_state = ?"
		f.args = append(f.args, cas)
	case "not_applied":
		f.where += " AND config_apply_state <> 'applied'"
	}
}

// buildFilter assembles the WHERE clause and its arguments from the query
// filters (trash, node_name, has_error_last_report, reboot, persistent, tag,
// stale, cert_at_risk, group). It writes a response and returns false on an
// invalid tag filter.
func (f *agentsDataTableFlow) buildFilter() bool {
	f.where = " WHERE 1=1"
	f.args = []interface{}{}

	// Trash filter: ?deleted=true lists deleted nodes, otherwise active ones.
	if f.r.URL.Query().Get("deleted") == "true" {
		f.where += " AND deleted_at IS NOT NULL"
	} else {
		f.where += " AND deleted_at IS NULL"
	}

	if nodeName := strings.TrimSpace(f.r.URL.Query().Get("node_name")); nodeName != "" {
		f.where += " AND node_name = ?"
		f.args = append(f.args, nodeName)
	}

	switch f.r.URL.Query().Get("has_error_last_report") {
	case "true":
		f.where += " AND has_error_last_report = 1"
	case "false":
		f.where += " AND has_error_last_report = 0"
	}

	// Reboot filters: ?reboot_pending=true|false, ?reboot_loop=true.
	switch f.r.URL.Query().Get("reboot_pending") {
	case "true":
		f.where += " AND reboot_pending = 1"
	case "false":
		f.where += " AND reboot_pending = 0"
	}
	if f.r.URL.Query().Get("reboot_loop") == "true" {
		f.where += " AND reboot_loop = 1"
	}

	// Persistent node filter: ?persistent=true|false.
	switch f.r.URL.Query().Get("persistent") {
	case "true":
		f.where += " AND persistent = 1"
	case "false":
		f.where += " AND persistent = 0"
	}

	f.addApplyStateFilter()

	for _, rawTag := range f.r.URL.Query()["tag"] {
		tagKey, tagValue, found := strings.Cut(rawTag, ":")
		if !found || tagKey == "" || tagValue == "" {
			http.Error(f.w, "Invalid tag filter, expected tag=key:value", http.StatusBadRequest)
			return false
		}
		f.where += " AND EXISTS (SELECT 1 FROM agent_tags at WHERE at.agent_id = agents.agent_id AND at.tag_key = ? AND at.tag_value = ?)"
		f.args = append(f.args, tagKey, tagValue)
	}

	// "Stale nodes" filter: last communication too old.
	if f.r.URL.Query().Get("stale") == "true" {
		staleDays, _ := strconv.Atoi(f.r.URL.Query().Get("stale_days"))
		cutoff := staleCutoff(staleDays)
		if f.isMSSQL {
			f.where += " AND (last_communication IS NULL OR last_communication < ?)"
			f.args = append(f.args, cutoff)
		} else {
			f.where += " AND COALESCE(julianday(COALESCE(last_communication, '')), 0) < julianday(?)"
			f.args = append(f.args, cutoff.Format("2006-01-02 15:04:05"))
		}
	}

	// "At-risk certificates" filter: expired or expiring within X days.
	if f.r.URL.Query().Get("cert_at_risk") == "true" {
		days, _ := strconv.Atoi(f.r.URL.Query().Get("cert_expiring_days"))
		clause, cutoff := certAtRiskClause(config.Current.Database.Driver, days)
		f.where += clause
		f.args = append(f.args, cutoff)
	}

	// Group filter: ?group=orphaned shows only the nodes whose effective group
	// is nil (the built-in "Orphaned" group). The resolution is rule-based (not
	// expressible in SQL), so we compute the orphaned agent_ids in Go.
	if f.r.URL.Query().Get("group") == "orphaned" {
		orphaned, _ := store.ListOrphanedAgentIDs(f.db)
		if len(orphaned) == 0 {
			f.where += " AND 1 = 0"
		} else {
			placeholders := strings.Repeat("?,", len(orphaned))
			placeholders = placeholders[:len(placeholders)-1]
			f.where += " AND agent_id IN (" + placeholders + ")"
			for _, id := range orphaned {
				f.args = append(f.args, id)
			}
		}
	}

	// R3 â€” ?group=quarantine shows only the nodes with no tag (never served a
	// configuration). Same rule-based resolution as the orphaned filter.
	if f.r.URL.Query().Get("group") == "quarantine" {
		quarantined, _ := store.ListQuarantinedAgentIDs(f.db)
		if len(quarantined) == 0 {
			f.where += " AND 1 = 0"
		} else {
			placeholders := strings.Repeat("?,", len(quarantined))
			placeholders = placeholders[:len(placeholders)-1]
			f.where += " AND agent_id IN (" + placeholders + ")"
			for _, id := range quarantined {
				f.args = append(f.args, id)
			}
		}
	}

	if f.search != "" {
		pattern := "%" + f.search + "%"
		f.where += " AND (node_name LIKE ? OR agent_id LIKE ? OR COALESCE(certificate_thumbprint, '') LIKE ? OR COALESCE(state, '') LIKE ? OR COALESCE(config_apply_state, '') LIKE ?)"
		f.args = append(f.args, pattern, pattern, pattern, pattern, pattern)
	}
	return true
}

// countRecords computes the total (unfiltered) count and the filtered count.
// It writes a response and returns false on a DB error.
func (f *agentsDataTableFlow) countRecords() bool {
	countBase := "SELECT COUNT(*) FROM agents" + f.where

	if f.r.URL.Query().Get("deleted") == "true" {
		if err := f.db.QueryRow("SELECT COUNT(*) FROM agents WHERE deleted_at IS NOT NULL").Scan(&f.recordsTotal); err != nil {
			http.Error(f.w, "DB count error", http.StatusInternalServerError)
			return false
		}
	} else {
		if err := f.db.QueryRow("SELECT COUNT(*) FROM agents WHERE deleted_at IS NULL").Scan(&f.recordsTotal); err != nil {
			http.Error(f.w, "DB count error", http.StatusInternalServerError)
			return false
		}
	}

	// #nosec G701 -- query is composed from fixed fragments plus parameterized
	// `?` placeholders (all user values travel in args); ORDER BY is whitelisted.
	if err := f.db.QueryRow(countBase, f.args...).Scan(&f.recordsFiltered); err != nil {
		http.Error(f.w, "DB count error", http.StatusInternalServerError)
		return false
	}
	return true
}

// queryRows runs the paged/sorted SELECT and scans every row, resolving each
// node's effective group. It writes a response and returns false on a DB error.
func (f *agentsDataTableFlow) queryRows() bool {
	query := "SELECT agent_id, node_name, lcm_version, registration_type, state, config_apply_state, config_apply_checked_at, certificate_thumbprint, certificate_notafter, last_communication, has_error_last_report, needs_recompile, reboot_pending, reboot_pending_since, reboot_requested_by, reboot_loop, reboot_request_count, persistent, deleted_at, deleted_by FROM agents" + f.where
	query += " ORDER BY " + f.orderCol + " " + f.orderDir

	if f.isMSSQL {
		query += " OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"
		f.args = append(f.args, f.start, f.length)
	} else {
		query += " LIMIT ? OFFSET ?"
		f.args = append(f.args, f.length, f.start)
	}

	// #nosec G701 -- query is composed from fixed fragments plus parameterized
	// `?` placeholders (all user values travel in args); ORDER BY is whitelisted.
	rows, err := f.db.Query(query, f.args...)
	if err != nil {
		http.Error(f.w, "DB query error", http.StatusInternalServerError)
		return false
	}
	defer rows.Close()

	data := make([]agentDTRow, 0)
	for rows.Next() {
		var row agentDTRow
		var lcmVersion, registrationType, state, configApplyState, configApplyCheckedAt, certThumb, certNotAfter, deletedAt, deletedBy *string
		var rebootPendingSince, rebootRequestedBy *string
		var hasErr, needsRecompile, rebootPending, rebootLoop, persistent bool
		var rebootRequestCount int
		if err := rows.Scan(&row.AgentID, &row.NodeName, &lcmVersion, &registrationType, &state, &configApplyState, &configApplyCheckedAt, &certThumb, &certNotAfter, &row.LastCommunication, &hasErr, &needsRecompile, &rebootPending, &rebootPendingSince, &rebootRequestedBy, &rebootLoop, &rebootRequestCount, &persistent, &deletedAt, &deletedBy); err != nil {
			http.Error(f.w, "DB scan error", http.StatusInternalServerError)
			return false
		}
		row.LCMVersion = lcmVersion
		row.RegistrationType = registrationType
		row.State = state
		row.ConfigApplyState = configApplyState
		row.ConfigApplyCheckedAt = configApplyCheckedAt
		row.CertificateThumbprint = certThumb
		row.CertificateNotAfter = certNotAfter
		row.HasErrorLastReport = hasErr
		row.NeedsRecompile = needsRecompile
		row.RebootPending = rebootPending
		row.RebootPendingSince = rebootPendingSince
		row.RebootRequestedBy = rebootRequestedBy
		row.RebootLoop = rebootLoop
		row.RebootRequestCount = rebootRequestCount
		row.Persistent = persistent
		row.DeletedAt = deletedAt
		row.DeletedBy = deletedBy
		// Effective group of the node: its resolved group name, "Quarantine" when
		// the node has no tag (R3, never served), or "Orphaned" when it is tagged
		// but matches no rule (served last).
		if g, gErr := store.ResolveAgentGroup(f.db, row.AgentID); gErr == nil && g != nil {
			row.GroupName = g.Name
		} else {
			// No resolved group: the node is either quarantined (no tag, never
			// served) or orphaned (tagged but no rule matches, served last). Fail
			// closed (F9): if we cannot resolve the quarantine state, present the
			// node as quarantined (never served) rather than served-last orphaned.
			q, qErr := store.AgentQuarantineState(f.db, row.AgentID)
			if qErr != nil || q {
				row.GroupName = store.QuarantineGroupName
			} else {
				row.GroupName = store.OrphanedGroupName
			}
		}
		data = append(data, row)
	}
	if err := rows.Err(); err != nil {
		http.Error(f.w, "DB query error", http.StatusInternalServerError)
		return false
	}
	rows.Close()
	statuses, err := store.DeploymentStatuses(f.db, time.Now().UTC(), store.DefaultSilentAfter)
	if err != nil {
		slog.Error("nodes list: deployment status", "error", err)
	}
	for i := range data {
		if d, ok := statuses[data[i].AgentID]; ok {
			data[i].Deployment = &d
		}
	}
	f.data = data
	return true
}

// render writes the DataTable JSON response.
func (f *agentsDataTableFlow) render() {
	f.w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(f.w).Encode(agentDTResponse{
		Draw:            f.draw,
		RecordsTotal:    f.recordsTotal,
		RecordsFiltered: f.recordsFiltered,
		Data:            f.data,
	})
}

// ListAgentsDataTableHandler implements the serverSide protocol of DataTables
// for the Nodes page: pagination, column sorting, global search and the same
// filters as GetAgentsHandler (trash, node_name, has_error_last_report,
// tag, stale). It is wired behind /api/v1/agents as soon as draw is present.
// The pool is injected at route registration (OPT6/F24).
func ListAgentsDataTableHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		f := &agentsDataTableFlow{w: w, r: r, db: dbConn, isMSSQL: store.IsMSSQL(config.Current.Database.Driver)}
		f.parseParams()
		if !f.buildFilter() {
			return
		}
		if !f.countRecords() {
			return
		}
		if !f.queryRows() {
			return
		}
		f.render()
	}
}
