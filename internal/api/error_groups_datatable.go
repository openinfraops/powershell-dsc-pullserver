package api

import (
	"database/sql"
	"encoding/json"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// errorGroupDTRow is the row returned to DataTable for the /web/errors page. It
// carries the detection flags used by the basic render (spike/new/trend) as well
// as the archived flag so the row can be archived/unarchived in place.
type errorGroupDTRow struct {
	Fingerprint         string     `json:"fingerprint"`
	Category            string     `json:"category"`
	ResourceType        string     `json:"resource_type"`
	SampleMessage       string     `json:"sample_message"`
	Status              string     `json:"status"`
	NodeCount           int        `json:"node_count"`
	FirstSeen           *time.Time `json:"first_seen"`
	LastSeen            *time.Time `json:"last_seen"`
	FirstConfigVersion  string     `json:"first_config_version"`
	Archived            bool       `json:"archived"`
	Spike               bool       `json:"spike"`
	New                 bool       `json:"new"`
	AfterDeployment     bool       `json:"after_deployment"`
	Trend               string     `json:"trend"`
	NodeCountLastHour   int        `json:"node_count_last_hour"`
	NodeCountPrevHour   int        `json:"node_count_prev_hour"`
	DetectionAlerted    bool       `json:"detection_alerted"`
	DetectionSuppressed bool       `json:"detection_suppressed"`
}

// errorGroupDTResponse is the JSON response expected by DataTable in serverSide
// mode (DataTables v1.x protocol).
type errorGroupDTResponse struct {
	Draw            int               `json:"draw"`
	RecordsTotal    int               `json:"recordsTotal"`
	RecordsFiltered int               `json:"recordsFiltered"`
	Data            []errorGroupDTRow `json:"data"`
}

// ErrorGroupsDataTableHandler implements the DataTables serverSide protocol for
// the /web/errors page: server-side pagination, column sorting, global search
// and the archived toggle, so the browser never loads the whole table. It is
// wired behind /api/v1/error_groups as soon as the `draw` parameter is present.
func ErrorGroupsDataTableHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		database := dbConn
		draw, _ := strconv.Atoi(r.URL.Query().Get("draw"))

		f, err := buildErrorGroupDTFilter(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// recordsTotal reflects the current view (archived + status/category/...)
		// without the global search; recordsFiltered additionally applies the
		// search, matching the other DataTables endpoints.
		totalFilter := f
		totalFilter.Search = ""
		recordsTotal, err := store.CountErrorGroups(database, totalFilter)
		if err != nil {
			http.Error(w, "DB count error", http.StatusInternalServerError)
			return
		}
		recordsFiltered, err := store.CountErrorGroups(database, f)
		if err != nil {
			http.Error(w, "DB count error", http.StatusInternalServerError)
			return
		}

		groups, err := store.ListErrorGroups(database, f)
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}

		// Compute detection flags only for the rows on the current page (never a
		// full-table scan on every page change).
		detMap := computeErrorGroupDetections(database, groups)
		data := scanErrorGroupRows(groups, detMap)

		writeErrorGroupDTJSON(w, errorGroupDTResponse{
			Draw:            draw,
			RecordsTotal:    recordsTotal,
			RecordsFiltered: recordsFiltered,
			Data:            data,
		})
	}
}

// buildErrorGroupDTFilter parses the DataTables pagination / search / sorting
// parameters and the view filter into the store.ErrorGroupFilter used by the
// count and list queries. The sort column index is validated and mapped to a
// fixed SQL token — the user value is never concatenated into the query — and the
// direction is limited to asc/desc.
func buildErrorGroupDTFilter(r *http.Request) (store.ErrorGroupFilter, error) {
	start, _ := strconv.Atoi(r.URL.Query().Get("start"))
	length, _ := strconv.Atoi(r.URL.Query().Get("length"))
	if length <= 0 || length > 5000 {
		length = 25
	}
	if start < 0 {
		start = 0
	}
	search := strings.TrimSpace(r.URL.Query().Get("search[value]"))

	orderColIdx, _ := strconv.Atoi(r.URL.Query().Get("order[0][column]"))
	orderCol := "last_seen"
	switch orderColIdx {
	case 0:
		orderCol = "fingerprint"
	case 1:
		orderCol = "category"
	case 2:
		orderCol = "sample_message"
	case 3:
		orderCol = "status"
	case 4:
		orderCol = "node_count"
	case 7:
		orderCol = "first_seen"
	case 8:
		orderCol = "last_seen"
	}
	orderDir := "asc"
	if r.URL.Query().Get("order[0][dir]") == "desc" {
		orderDir = "desc"
	}

	f, err := parseErrorGroupFilter(r)
	if err != nil {
		return store.ErrorGroupFilter{}, err
	}
	if raw := r.URL.Query().Get("archived"); raw == "true" || raw == "1" {
		v := true
		f.Archived = &v
	} else if raw == "false" || raw == "0" {
		v := false
		f.Archived = &v
	} else {
		// Default view: active (non-archived) groups.
		v := false
		f.Archived = &v
	}
	f.Search = search
	f.OrderBy = orderCol
	f.OrderDir = orderDir
	f.Offset = start
	f.Limit = length
	return f, nil
}

// computeErrorGroupDetections computes the detection flags (spike/new/trend/...)
// only for the fingerprints on the current page.
func computeErrorGroupDetections(database *sql.DB, groups []store.ErrorGroup) map[string]*store.DetectionResult {
	detMap := map[string]*store.DetectionResult{}
	fingerprints := make([]string, len(groups))
	for i, g := range groups {
		fingerprints[i] = g.Fingerprint
	}
	if detections, derr := store.ComputeGroupDetectionScoped(database, errorDetectionParams(), fingerprints); derr == nil {
		for i := range detections {
			d := detections[i]
			detMap[d.Fingerprint] = &d
		}
	}
	return detMap
}

// scanErrorGroupRows maps a page of store.ErrorGroup rows into the DataTable row
// shape, escaping the sample message and overlaying the detection flags.
func scanErrorGroupRows(groups []store.ErrorGroup, detMap map[string]*store.DetectionResult) []errorGroupDTRow {
	data := make([]errorGroupDTRow, 0, len(groups))
	for _, g := range groups {
		row := errorGroupDTRow{
			Fingerprint:        g.Fingerprint,
			Category:           g.Category,
			ResourceType:       g.ResourceType,
			SampleMessage:      html.EscapeString(g.SampleMessage),
			Status:             g.Status,
			NodeCount:          g.NodeCount,
			FirstSeen:          timePtr(g.FirstSeen, !g.FirstSeen.IsZero()),
			LastSeen:           timePtr(g.LastSeen, !g.LastSeen.IsZero()),
			FirstConfigVersion: g.FirstConfigVersion,
			Archived:           g.Archived,
		}
		if det := detMap[g.Fingerprint]; det != nil {
			row.Spike = det.Spike
			row.New = det.New
			row.AfterDeployment = det.AfterDeployment
			row.Trend = det.Trend
			row.NodeCountLastHour = det.NodeCountLastHour
			row.NodeCountPrevHour = det.NodeCountPrevHour
			row.DetectionAlerted = det.Alerted
			row.DetectionSuppressed = det.Suppressed
		}
		data = append(data, row)
	}
	return data
}

// writeErrorGroupDTJSON writes the DataTables serverSide JSON response.
func writeErrorGroupDTJSON(w http.ResponseWriter, resp errorGroupDTResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
