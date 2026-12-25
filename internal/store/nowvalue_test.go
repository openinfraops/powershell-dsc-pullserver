package store

import (
	"testing"
	"time"
)

// TestNowValueKeepsDriverTimestampFormat pins the driver-aware timestamp
// binding. Refactoring the previous NowExpr/db.CURRENT_TIMESTAMP string
// concatenation into a bound parameter must NOT change what lands on disk:
//
//   - SQLite: a UTC "2006-01-02 15:04:05" string. Binding a raw time.Time
//     would serialize to RFC3339 ("...T...Z") and mix formats with existing
//     rows, breaking lexicographic ORDER BY and string date-range filters.
//   - MSSQL: a time.Time (DATETIME2), equivalent to the old GETUTCDATE().
func TestNowValueKeepsDriverTimestampFormat(t *testing.T) {
	sqliteVal := NowValue("sqlite")
	s, ok := sqliteVal.(string)
	if !ok {
		t.Fatalf("NowValue(\"sqlite\") = %T, want string", sqliteVal)
	}
	if len(s) != len("2006-01-02 15:04:05") || s[4] != '-' || s[10] != ' ' {
		t.Fatalf("NowValue(\"sqlite\") = %q, want 2006-01-02 15:04:05", s)
	}
	if _, err := time.Parse("2006-01-02 15:04:05", s); err != nil {
		t.Fatalf("NowValue(\"sqlite\") not parseable by the legacy layout: %v", err)
	}
	if _, ok := NowValue("mssql").(time.Time); !ok {
		t.Fatalf("NowValue(\"mssql\") = %T, want time.Time", NowValue("mssql"))
	}
	if _, ok := NowValue("sqlserver").(time.Time); !ok {
		t.Fatalf("NowValue(\"sqlserver\") = %T, want time.Time", NowValue("sqlserver"))
	}
}
