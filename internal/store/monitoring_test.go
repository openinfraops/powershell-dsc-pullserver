package store

import (
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestStalestLastReportAge_IgnoresPreEnrolledSentinel(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE agents (id INTEGER PRIMARY KEY AUTOINCREMENT, last_communication TEXT, deleted_at TEXT)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	// Pre-enrolled placeholder (SQLite sentinel) plus one stale real node.
	if _, err := db.Exec(`INSERT INTO agents (last_communication, deleted_at) VALUES ('0000-00-01 00:00:00', NULL), ('2026-12-20 00:00:00', NULL)`); err != nil {
		t.Fatalf("insert: %v", err)
	}

	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	got, err := StalestLastReportAge(db, now)
	if err != nil {
		t.Fatalf("StalestLastReportAge: %v", err)
	}
	want := int64(7 * 24 * time.Hour / time.Second)
	if got != want {
		t.Fatalf("got %d seconds, want %d", got, want)
	}
}
