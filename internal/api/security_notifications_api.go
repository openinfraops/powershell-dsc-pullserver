package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// securityNotificationResponse is the JSON shape of a reviewable security
// notification, distinct from other payloads and using snake_case keys.
type securityNotificationResponse struct {
	ID              int64  `json:"id"`
	Action          string `json:"action"`
	Target          string `json:"target"`
	Actor           string `json:"actor"`
	Severity        string `json:"severity"`
	Details         string `json:"details"`
	Status          string `json:"status"`
	OccurrenceCount int    `json:"occurrence_count"`
	FirstSeen       string `json:"first_seen"`
	LastSeen        string `json:"last_seen"`
	AcknowledgedBy  string `json:"acknowledged_by"`
	AcknowledgedAt  string `json:"acknowledged_at"`
	CreatedAt       string `json:"created_at"`
}

func toSecurityNotificationResponse(n store.SecurityNotification) securityNotificationResponse {
	return securityNotificationResponse{
		ID:              n.ID,
		Action:          n.Action,
		Target:          n.Target,
		Actor:           n.Actor,
		Severity:        n.Severity,
		Details:         n.Details,
		Status:          n.Status,
		OccurrenceCount: n.OccurrenceCount,
		FirstSeen:       n.FirstSeen,
		LastSeen:        n.LastSeen,
		AcknowledgedBy:  n.AcknowledgedBy,
		AcknowledgedAt:  n.AcknowledgedAt,
		CreatedAt:       n.CreatedAt,
	}
}

// trayErrorGroup is the minimal JSON shape of an open error group listed in the
// notification tray (the same data the /web/errors page lists, but trimmed for a
// compact dropdown).
type trayErrorGroup struct {
	Fingerprint   string `json:"fingerprint"`
	Category      string `json:"category"`
	ResourceType  string `json:"resource_type"`
	SampleMessage string `json:"sample_message"`
	LastSeen      string `json:"last_seen"`
	NodeCount     int    `json:"node_count"`
}

func toTrayErrorGroup(g store.ErrorGroup) trayErrorGroup {
	last := ""
	if !g.LastSeen.IsZero() {
		last = g.LastSeen.UTC().Format("2006-01-02 15:04:05")
	}
	return trayErrorGroup{
		Fingerprint:   g.Fingerprint,
		Category:      g.Category,
		ResourceType:  g.ResourceType,
		SampleMessage: g.SampleMessage,
		LastSeen:      last,
		NodeCount:     g.NodeCount,
	}
}

// SecurityNotificationListHandler handles GET /api/v1/notifications (admin
// only). Filters: status, action, severity, limit, offset.
func SecurityNotificationListHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := dbConn
		f := store.SecurityNotificationFilter{
			Status:   r.URL.Query().Get("status"),
			Action:   r.URL.Query().Get("action"),
			Severity: r.URL.Query().Get("severity"),
			Offset:   parseIntDefault(r.URL.Query().Get("offset"), 0),
			Limit:    parseIntDefault(r.URL.Query().Get("limit"), 50),
		}
		items, err := store.ListSecurityNotifications(database, f)
		if err != nil {
			logs.Errorf("SecurityNotificationListHandler: DB query error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		total, err := store.CountSecurityNotifications(database, f)
		if err != nil {
			logs.Errorf("SecurityNotificationListHandler: DB count error: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		responses := make([]securityNotificationResponse, 0, len(items))
		for _, n := range items {
			responses = append(responses, toSecurityNotificationResponse(n))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"notifications": responses,
			"total":         total,
			"offset":        f.Offset,
			"limit":         f.Limit,
		})
	}
}

// SecurityNotificationAcknowledgeHandler handles PUT /api/v1/notifications/{id}
// (admin only): set the status to "acknowledged" (default) or "open" (reopen),
// mirroring the error-groups workflow.
func SecurityNotificationAcknowledgeHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := dbConn
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, "Invalid notification id", http.StatusBadRequest)
			return
		}
		var req struct {
			Status string `json:"status"`
		}
		body := http.MaxBytesReader(w, r.Body, 1<<20)
		if r.Body != nil {
			_ = json.NewDecoder(body).Decode(&req)
		}
		status := req.Status
		if status == "" {
			status = store.NotificationStatusAcknowledged
		}
		if status != store.NotificationStatusAcknowledged && status != store.NotificationStatusOpen {
			http.Error(w, "Invalid status", http.StatusBadRequest)
			return
		}
		n, err := store.SetSecurityNotificationStatus(database, id, status, currentUserEmail(r, database), time.Now())
		if err != nil {
			logs.Errorf("SecurityNotificationAcknowledgeHandler: DB update error: %s", err.Error())
			http.Error(w, "DB update error", http.StatusInternalServerError)
			return
		}
		if n == 0 {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": status, "id": id})
	}
}

// SecurityNotificationSummaryHandler handles GET /api/v1/notifications/summary.
// It powers the top-right notification tray. It returns the count of open error
// groups for any authenticated user; the count (and recent items) of open
// security notifications is returned only to admins, since it exposes sensitive
// security events.
func SecurityNotificationSummaryHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		database := dbConn

		openErrors, err := store.CountErrorGroups(database, store.ErrorGroupFilter{Status: store.ErrorGroupStatusOpen})
		if err != nil {
			logs.Errorf("SecurityNotificationSummaryHandler: error count: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		// Trimmed list of open error groups for the tray (non-sensitive, visible to
		// every authenticated user).
		openGroupItems, err := store.ListErrorGroups(database, store.ErrorGroupFilter{Status: store.ErrorGroupStatusOpen, Limit: 8})
		if err != nil {
			logs.Errorf("SecurityNotificationSummaryHandler: error list: %s", err.Error())
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		errorGroups := make([]trayErrorGroup, 0, len(openGroupItems))
		for _, g := range openGroupItems {
			errorGroups = append(errorGroups, toTrayErrorGroup(g))
		}

		out := map[string]interface{}{
			"open_errors": openErrors,
			"errors":      errorGroups,
		}

		if auth.IsAdmin(r, database) {
			openSecurity, err := store.CountOpenSecurityNotifications(database)
			if err != nil {
				logs.Errorf("SecurityNotificationSummaryHandler: security count: %s", err.Error())
				http.Error(w, "DB query error", http.StatusInternalServerError)
				return
			}
			recent, err := store.ListSecurityNotifications(database, store.SecurityNotificationFilter{
				Status: store.NotificationStatusOpen,
				Limit:  8,
			})
			if err != nil {
				logs.Errorf("SecurityNotificationSummaryHandler: recent list: %s", err.Error())
				http.Error(w, "DB query error", http.StatusInternalServerError)
				return
			}
			responses := make([]securityNotificationResponse, 0, len(recent))
			for _, n := range recent {
				responses = append(responses, toSecurityNotificationResponse(n))
			}
			out["open_security"] = openSecurity
			out["security"] = responses
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}
