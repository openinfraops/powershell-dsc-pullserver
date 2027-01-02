package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// configModelDTRow is the row returned to DataTable (without the mof_file BLOB,
// useless for a list and heavy to transfer).
type configModelDTRow struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	OriginalName *string    `json:"original_name,omitempty"`
	PreviousID   *int64     `json:"previous_id,omitempty"`
	UploadDate   time.Time  `json:"upload_date"`
	UploadedBy   string     `json:"uploaded_by"`
	LastUsage    *time.Time `json:"last_usage,omitempty"`
}

// configModelDTResponse is the JSON response expected by DataTable in
// serverSide mode (DataTables v1.x protocol).
type configModelDTResponse struct {
	Draw            int                `json:"draw"`
	RecordsTotal    int                `json:"recordsTotal"`
	RecordsFiltered int                `json:"recordsFiltered"`
	Data            []configModelDTRow `json:"data"`
}

// ListConfigurationModelsDataTableHandler implements the DataTables
// serverSide protocol for the Configurations page. It is wired behind the
// /api/v1/configuration_models endpoint (instead of the "current" handler that
// returns the full list) when the draw parameter is present, enabling
// pagination, column sorting and search.
func ListConfigurationModelsDataTableHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		draw, _ := strconv.Atoi(r.URL.Query().Get("draw"))
		start, length := configModelDTPagination(r)
		search := strings.TrimSpace(r.URL.Query().Get("search[value]"))
		orderCol, orderDir := configModelDTOrder(r)
		isMSSQL := store.IsMSSQL(config.Current.Database.Driver)
		where, args := configModelDTWhere(search, isMSSQL)

		recordsTotal, recordsFiltered, err := countConfigModelRows(dbConn, where, args)
		if err != nil {
			http.Error(w, "DB count error", http.StatusInternalServerError)
			return
		}

		// Build the paginated + sorted query.
		query := "SELECT id, name, original_name, previous_id, upload_date, uploaded_by, last_usage FROM configuration_model" + where
		query += " ORDER BY " + orderCol + " " + orderDir
		if isMSSQL {
			query += " OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"
			args = append(args, start, length)
		} else {
			query += " LIMIT ? OFFSET ?"
			args = append(args, length, start)
		}

		rows, err := dbConn.Query(query, args...)
		if err != nil {
			http.Error(w, "DB query error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		data, err := scanConfigModelRows(rows)
		if err != nil {
			internalError(w, r, "configuration_model: scan rows", err)
			return
		}

		writeConfigModelDTJSON(w, configModelDTResponse{
			Draw:            draw,
			RecordsTotal:    recordsTotal,
			RecordsFiltered: recordsFiltered,
			Data:            data,
		})
	}
}

// configModelDTPagination parses and clamps the DataTables start/length params.
func configModelDTPagination(r *http.Request) (start, length int) {
	start, _ = strconv.Atoi(r.URL.Query().Get("start"))
	length, _ = strconv.Atoi(r.URL.Query().Get("length"))
	if length <= 0 || length > 5000 {
		length = 25
	}
	if start < 0 {
		start = 0
	}
	return start, length
}

// configModelDTOrder maps the DataTable column index to a fixed SQL column and
// validates the direction (never concatenating the user value into ORDER BY).
func configModelDTOrder(r *http.Request) (orderCol, orderDir string) {
	orderColIdx, _ := strconv.Atoi(r.URL.Query().Get("order[0][column]"))
	orderCol = "id"
	switch orderColIdx {
	case 1:
		orderCol = "name"
	case 2:
		orderCol = "uploaded_by"
	case 3:
		orderCol = "upload_date"
	case 4:
		orderCol = "last_usage"
	}
	orderDir = "asc"
	if r.URL.Query().Get("order[0][dir]") == "desc" {
		orderDir = "desc"
	}
	return orderCol, orderDir
}

// configModelDTWhere builds the WHERE clause (only the latest version of each
// config, plus the optional global search) and its parameterized args.
func configModelDTWhere(search string, isMSSQL bool) (string, []interface{}) {
	where := " WHERE original_name = name"
	args := []interface{}{}
	if search != "" {
		pattern := "%" + search + "%"
		if isMSSQL {
			where += " AND (name LIKE ? OR uploaded_by LIKE ? OR CONVERT(NVARCHAR(50), id) LIKE ?)"
		} else {
			where += " AND (name LIKE ? OR uploaded_by LIKE ? OR CAST(id AS TEXT) LIKE ?)"
		}
		args = append(args, pattern, pattern, pattern)
	}
	return where, args
}

// countConfigModelRows returns the unfiltered (total) and filtered row counts.
func countConfigModelRows(database *sql.DB, where string, args []interface{}) (int, int, error) {
	var recordsTotal, recordsFiltered int
	if err := database.QueryRow("SELECT COUNT(*) FROM configuration_model WHERE original_name = name").Scan(&recordsTotal); err != nil {
		return 0, 0, err
	}
	if err := database.QueryRow("SELECT COUNT(*) FROM configuration_model"+where, args...).Scan(&recordsFiltered); err != nil {
		return 0, 0, err
	}
	return recordsTotal, recordsFiltered, nil
}

// scanConfigModelRows scans the configuration rows into the DataTable row shape.
func scanConfigModelRows(rows *sql.Rows) ([]configModelDTRow, error) {
	data := make([]configModelDTRow, 0)
	for rows.Next() {
		var row configModelDTRow
		var origName sql.NullString
		var prevID sql.NullInt64
		var uploadDate string
		var lastUsage sql.NullString
		if err := rows.Scan(&row.ID, &row.Name, &origName, &prevID, &uploadDate, &row.UploadedBy, &lastUsage); err != nil {
			return nil, fmt.Errorf("DB scan error")
		}
		if origName.Valid {
			row.OriginalName = &origName.String
		}
		if prevID.Valid {
			v := prevID.Int64
			row.PreviousID = &v
		}
		row.UploadDate = utils.ParseTimeFlexible(uploadDate)
		if lastUsage.Valid && lastUsage.String != "" {
			t := utils.ParseTimeFlexible(lastUsage.String)
			row.LastUsage = &t
		} else {
			row.LastUsage = nil
		}
		data = append(data, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("DB query error")
	}
	return data, nil
}

// writeConfigModelDTJSON writes the DataTables serverSide JSON response.
func writeConfigModelDTJSON(w http.ResponseWriter, resp configModelDTResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
