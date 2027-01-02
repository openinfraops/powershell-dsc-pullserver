package store

import (
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// TestMSSQL_LoginLanguageWarning: `migrate --check` warns when the login reads a date
// written as text with the day and the month swapped, and only then. The CI runs it with an
// English and with a French login.
func TestMSSQL_LoginLanguageWarning(t *testing.T) {
	db := mssqlRolloutTestDB(t)
	var swapped bool
	if err := db.QueryRow(`SELECT CASE WHEN TRY_CONVERT(datetime, '2026-12-29') IS NULL THEN 1 ELSE 0 END`).Scan(&swapped); err != nil {
		t.Fatalf("read a date: %v", err)
	}
	report, err := CheckMigrationReadiness(db, &config.DBConfig{Driver: "mssql"})
	if err != nil {
		t.Fatalf("CheckMigrationReadiness: %v", err)
	}
	if got := len(report.DateFormatWarnings) > 0; got != swapped {
		t.Errorf("day and month swapped: %v, warnings: %q", swapped, report.DateFormatWarnings)
	}
}
