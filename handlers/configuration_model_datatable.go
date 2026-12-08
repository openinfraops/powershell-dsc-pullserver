package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/utils"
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

// isMSSQLDriver determines whether the current DB driver is MSSQL (vs SQLite).
func isMSSQLDriver(driver string) bool {
	d := strings.ToLower(driver)
	return strings.Contains(d, "mssql") || strings.Contains(d, "sqlserver")
}

// ListConfigurationModelsDataTableHandler implements the DataTables
// serverSide protocol for the Configurations page. It is wired behind the
// /api/v1/configuration_models endpoint (instead of the "current" handler that
// returns the full list) when the draw parameter is present, enabling
// pagination, column sorting and search.
func ListConfigurationModelsDataTableHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	dbConn := db.Shared()

	draw, _ := strconv.Atoi(r.URL.Query().Get("draw"))
	start, _ := strconv.Atoi(r.URL.Query().Get("start"))
	length, _ := strconv.Atoi(r.URL.Query().Get("length"))
	if length <= 0 || length > 5000 {
		length = 25
	}
	if start < 0 {
		start = 0
	}

	search := strings.TrimSpace(r.URL.Query().Get("search[value]"))

	// Sorting: the DataTable column index is validated and mapped to a fixed
	// SQL column, never concatenating the user value into the query (ORDER BY).
	// The sort direction is limited to 'asc'/'desc'.
	orderColIdx, _ := strconv.Atoi(r.URL.Query().Get("order[0][column]"))
	orderCol := "id"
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
	orderDir := "asc"
	if r.URL.Query().Get("order[0][dir]") == "desc" {
		orderDir = "desc"
	}

	isMSSQL := isMSSQLDriver(global.AppConfig.Database.Driver)

	// Common WHERE clauses: only the latest version of each config.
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

	// Total count (unfiltered) and filtered count.
	var recordsTotal, recordsFiltered int
	if err := dbConn.QueryRow("SELECT COUNT(*) FROM configuration_model WHERE original_name = name").Scan(&recordsTotal); err != nil {
		http.Error(w, "DB count error", http.StatusInternalServerError)
		return
	}
	if err := dbConn.QueryRow("SELECT COUNT(*) FROM configuration_model"+where, args...).Scan(&recordsFiltered); err != nil {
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

	data := make([]configModelDTRow, 0)
	for rows.Next() {
		var row configModelDTRow
		var origName sql.NullString
		var prevID sql.NullInt64
		var uploadDate string
		var lastUsage sql.NullString
		if err := rows.Scan(&row.ID, &row.Name, &origName, &prevID, &uploadDate, &row.UploadedBy, &lastUsage); err != nil {
			http.Error(w, "DB scan error", http.StatusInternalServerError)
			return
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
		http.Error(w, "DB query error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(configModelDTResponse{
		Draw:            draw,
		RecordsTotal:    recordsTotal,
		RecordsFiltered: recordsFiltered,
		Data:            data,
	})
}
