package api

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

func splitCSVValues(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		v := strings.TrimSpace(p)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func parseDateParam(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	layouts := []string{
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
		"2006-01-02 15:04:05",
		"2006-01-02 15:04",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func auditFilterFromRequest(r *http.Request) (store.AuditFilter, bool) {
	f := store.AuditFilter{}

	f.Limit = 20
	f.Offset = 0
	if rawLength := r.URL.Query().Get("length"); rawLength != "" {
		parsed, err := strconv.Atoi(rawLength)
		if err != nil || parsed <= 0 {
			return f, false
		}
		if parsed > 200 {
			parsed = 200
		}
		f.Limit = parsed
	} else if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			return f, false
		}
		if parsed > 200 {
			parsed = 200
		}
		f.Limit = parsed
	}

	if rawStart := r.URL.Query().Get("start"); rawStart != "" {
		parsed, err := strconv.Atoi(rawStart)
		if err != nil || parsed < 0 {
			return f, false
		}
		f.Offset = parsed
	} else if rawOffset := r.URL.Query().Get("offset"); rawOffset != "" {
		parsed, err := strconv.Atoi(rawOffset)
		if err != nil || parsed < 0 {
			return f, false
		}
		f.Offset = parsed
	}

	f.Search = strings.TrimSpace(r.URL.Query().Get("search[value]"))
	if f.Search == "" {
		f.Search = strings.TrimSpace(r.URL.Query().Get("search"))
	}

	f.Users = splitCSVValues(r.URL.Query().Get("users"))
	f.Actions = splitCSVValues(r.URL.Query().Get("actions"))

	var err bool
	f.DateFrom, f.HasDateFrom = parseDateParam(r.URL.Query().Get("date_from"))
	if raw := strings.TrimSpace(r.URL.Query().Get("date_from")); raw != "" && !f.HasDateFrom {
		err = true
	}
	f.DateTo, f.HasDateTo = parseDateParam(r.URL.Query().Get("date_to"))
	if raw := strings.TrimSpace(r.URL.Query().Get("date_to")); raw != "" && !f.HasDateTo {
		err = true
	}
	if err {
		return f, false
	}
	return f, true
}

// AuditListHandler returns paginated audit entries (GET /api/v1/audit). The store
// is injected at route registration (OPT6/F24).
func AuditListHandler(s *store.AuditStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		draw := 0
		if rawDraw := r.URL.Query().Get("draw"); rawDraw != "" {
			if parsed, e := strconv.Atoi(rawDraw); e == nil && parsed >= 0 {
				draw = parsed
			}
		}

		f, ok := auditFilterFromRequest(r)
		if !ok {
			http.Error(w, "Invalid query filter", http.StatusBadRequest)
			return
		}

		// DataTables column ordering maps to an audit column.
		orderBy := "created_at"
		orderDir := "DESC"
		orderColumn := r.URL.Query().Get("order[0][column]")
		if orderColumn == "" {
			orderColumn = r.URL.Query().Get("orderColumn")
		}
		if orderColumn != "" {
			switch orderColumn {
			case "0":
				orderBy = "user_email"
			case "1":
				orderBy = "action"
			case "2":
				orderBy = "target"
			case "3":
				orderBy = "details"
			case "4":
				orderBy = "created_at"
			}
		}
		orderDirParam := r.URL.Query().Get("order[0][dir]")
		if orderDirParam == "" {
			orderDirParam = r.URL.Query().Get("orderDir")
		}
		if strings.EqualFold(orderDirParam, "asc") {
			orderDir = "ASC"
		}
		f.OrderBy = orderBy
		f.OrderDir = orderDir

		expanded, total, filteredTotal, err := s.ListAudit(f)
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		hasMore := len(expanded) > f.Limit
		audits := expanded
		if hasMore {
			audits = audits[:f.Limit]
		}

		w.Header().Set("Content-Type", "application/json")
		payload := map[string]interface{}{
			"items":    audits,
			"limit":    f.Limit,
			"offset":   f.Offset,
			"has_more": hasMore,
			"total":    total,
			"filtered": filteredTotal,
		}
		if draw > 0 {
			payload["draw"] = draw
			payload["recordsTotal"] = total
			payload["recordsFiltered"] = filteredTotal
			payload["data"] = audits
		}
		_ = json.NewEncoder(w).Encode(payload)
	}
}

// AuditFilterOptionsHandler returns distinct users/actions for audit filters.
func AuditFilterOptionsHandler(s *store.AuditStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		users, actions, err := s.Options()
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"users":   users,
			"actions": actions,
		})
	}
}

// AuditExportCSVHandler exports audit rows as CSV and applies optional search filter.
func AuditExportCSVHandler(s *store.AuditStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f, ok := auditFilterFromRequest(r)
		if !ok {
			http.Error(w, "Invalid query filter", http.StatusBadRequest)
			return
		}
		rows, err := s.ExportCSV(f)
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"audit_export.csv\"")

		cw := csv.NewWriter(w)
		defer cw.Flush()
		_ = cw.Write([]string{"Email", "Action", "Target", "Details", "Date"})
		for _, r := range rows {
			// Anyone can choose the e-mail of a failed sign-in, without an account.
			_ = cw.Write([]string{
				neutralCSVFormula(r.Email), neutralCSVFormula(r.Action), neutralCSVFormula(r.Target),
				neutralCSVFormula(r.Details), neutralCSVFormula(r.CreatedAt),
			})
		}
	}
}

// auditExportJSONEntry is a machine-friendly JSON shape for the bulk audit
// export, using snake_case keys and including the structured before/after
// values (gap #7). It is distinct from schema.Audit so the existing
// DataTables payload is left untouched.
type auditExportJSONEntry struct {
	ID          int64  `json:"id"`
	UserEmail   string `json:"user_email"`
	Action      string `json:"action"`
	Target      string `json:"target"`
	Details     string `json:"details"`
	BeforeValue string `json:"before_value"`
	AfterValue  string `json:"after_value"`
	IPAddress   string `json:"ip_address"`
	CreatedAt   string `json:"created_at"`
}

// AuditExportJSONHandler exports the full audit trail as a JSON array
// (GET /api/v1/audit/export/json) for SIEM / machine consumption. It applies
// the same optional filters as the list endpoint and supports an `after_id`
// parameter so a consumer can read the trail incrementally (rows with id >
// after_id, ordered by id ascending). Admin only.
func AuditExportJSONHandler(s *store.AuditStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f, ok := auditFilterFromRequest(r)
		if !ok {
			http.Error(w, "Invalid query filter", http.StatusBadRequest)
			return
		}
		if raw := strings.TrimSpace(r.URL.Query().Get("after_id")); raw != "" {
			parsed, e := strconv.ParseInt(raw, 10, 64)
			if e != nil || parsed < 0 {
				http.Error(w, "Invalid after_id", http.StatusBadRequest)
				return
			}
			f.AfterID = parsed
		}

		rows, err := s.ExportJSON(f)
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=\"audit_export.json\"")

		// Stream a JSON array (compact), then a trailing newline.
		if _, err := w.Write([]byte("[")); err != nil {
			return
		}
		for i, a := range rows {
			if i > 0 {
				if _, err := w.Write([]byte(",")); err != nil {
					return
				}
			}
			b, err := json.Marshal(auditExportJSONEntry{
				ID:          a.ID,
				UserEmail:   a.UserEmail,
				Action:      a.Action,
				Target:      a.Target,
				Details:     a.Details,
				BeforeValue: a.BeforeValue,
				AfterValue:  a.AfterValue,
				IPAddress:   a.IPAddress,
				CreatedAt:   a.CreatedAt,
			})
			if err != nil {
				continue
			}
			if _, err := w.Write(b); err != nil {
				return
			}
		}
		if _, err := w.Write([]byte("]")); err != nil {
			return
		}
		_, _ = w.Write([]byte("\n"))
	}
}
