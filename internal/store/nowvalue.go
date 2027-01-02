package store

import (
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// currentDriver returns the configured database driver, falling back to "sqlite"
// when config.Current is unset (unit tests). It is the established driver
// accessor for store functions that need the driver but do not receive it as a
// parameter (see isMSSQL in error_groups.go); the application always sets
// config.Current at start-up.
func currentDriver() string {
	if config.Current != nil && config.Current.Database.Driver != "" {
		return config.Current.Database.Driver
	}
	return "sqlite"
}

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
	return timeValue(driver, time.Now())
}

// Now is NowValue for the configured driver.
func Now() interface{} { return NowValue(currentDriver()) }

// timeValue is NowValue for a given time.
func timeValue(driver string, t time.Time) interface{} {
	if IsMSSQL(driver) {
		return t.UTC()
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}
