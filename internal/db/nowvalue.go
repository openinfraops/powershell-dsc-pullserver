package db

import (
	"strings"
	"time"
)

// NowValue returns a value to bind (as a SQL parameter, never concatenated)
// that preserves the on-disk timestamp format each driver has historically
// produced for the frontend and the Go readers.
//
//   - SQLite stores UTC timestamps as the text "2006-01-02 15:04:05" (the format
//     produced by CURRENT_TIMESTAMP and by the frontend's parseUtc). Binding a
//     time.Time would instead serialize to RFC3339 with a 'T' separator and
//     sub-second precision, mixing formats with the rows existing databases
//     already contain and breaking lexicographic ORDER BY and string date-range
//     comparisons (a 'T' sorts after a space).
//   - MSSQL columns are DATETIME2, so a time.Time is bound directly — identical
//     to the previous GETUTCDATE().
func NowValue(driver string) interface{} {
	if d := strings.ToLower(driver); d == "mssql" || d == "sqlserver" {
		return time.Now().UTC()
	}
	return time.Now().UTC().Format("2006-01-02 15:04:05")
}
