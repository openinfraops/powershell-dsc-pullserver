package store

import (
	"database/sql"
	"testing"
	"time"
)

// usageDB returns a migrated database with one configuration, "Web", whose
// last_usage is the given value (nil = never used).
func usageDB(t *testing.T, lastUsage interface{}) *sql.DB {
	t.Helper()
	db := openMigratedSQLite(t)
	if _, err := db.Exec(`INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, last_usage) VALUES ('Web', 'Web', 'test', 'x', ?)`, lastUsage); err != nil {
		t.Fatalf("insert configuration: %v", err)
	}
	return db
}

func readUsage(t *testing.T, db *sql.DB) time.Time {
	t.Helper()
	var raw interface{}
	if err := db.QueryRow(`SELECT last_usage FROM configuration_model WHERE name = 'Web'`).Scan(&raw); err != nil {
		t.Fatalf("read last_usage: %v", err)
	}
	ts, ok := parseDBTime(raw)
	if !ok {
		t.Fatalf("last_usage is missing or not readable: %v", raw)
	}
	return ts
}

// The date of the last use is written at most once per hour.
func TestMaybeTouchConfigurationUsage(t *testing.T) {
	ago := func(d time.Duration) interface{} { return timeValue("sqlite", time.Now().Add(-d)) }
	for _, tc := range []struct {
		name      string
		lastUsage interface{}
		written   bool
	}{
		{"never used", nil, true},
		{"used 50 minutes ago", ago(50 * time.Minute), false},
		{"used 2 hours ago", ago(2 * time.Hour), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := usageDB(t, tc.lastUsage)
			// The name sent by a node can have another case.
			if err := MaybeTouchConfigurationUsage(db, "sqlite", "WEB"); err != nil {
				t.Fatalf("MaybeTouchConfigurationUsage: %v", err)
			}
			got := readUsage(t, db)
			if tc.written && time.Since(got) > time.Minute {
				t.Errorf("last_usage = %s, want now", got)
			}
			if before, _ := parseDBTime(tc.lastUsage); !tc.written && !got.Equal(before) {
				t.Errorf("last_usage = %s, want %s (unchanged)", got, before)
			}
		})
	}
	t.Run("unknown configuration", func(t *testing.T) {
		if err := MaybeTouchConfigurationUsage(usageDB(t, nil), "sqlite", "Other"); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

// With a recent date, a node must not wait for the write lock of SQLite, which an
// import can hold.
func TestMaybeTouchConfigurationUsage_RecentDateTakesNoWriteLock(t *testing.T) {
	db := usageDB(t, NowValue("sqlite"))
	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE configuration_model SET uploaded_by = 'import'`); err != nil {
		t.Fatalf("take the write lock: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- MaybeTouchConfigurationUsage(db, "sqlite", "Web") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("MaybeTouchConfigurationUsage: %v", err)
		}
	case <-time.After(2 * time.Second):
		_ = tx.Rollback()
		<-done
		t.Fatal("blocked by the write lock")
	}
}
