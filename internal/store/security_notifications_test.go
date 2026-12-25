package store

import (
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// setupSecurityNotifDB creates an in-memory SQLite database with the full
// production schema applied via the migration runner (the single source of
// truth), so the security_notifications table exists as on any real install.
func setupSecurityNotifDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	database.SetMaxOpenConns(1)
	t.Cleanup(func() { database.Close() })
	if err := Migrate(database, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return database
}

func TestSensitiveSecurityNotification(t *testing.T) {
	cases := []struct {
		action    string
		details   string
		sensitive bool
		severity  string
	}{
		{"agent.overwrite", "thumbprint changed", true, "high"},
		{"agent.collision", "name collision", true, "high"},
		{"agent.identity_merge", "identity merge", true, "high"},
		{"agent.reregistration", "mode=deny outcome=denied", true, "medium"},
		{"agent.reregistration", "mode=allow outcome=allowed", false, ""},
		{"agent.reregistration", "outcome=proof_failed", true, "medium"},
		{"login.failed", "invalid password", true, "medium"},
		{"configuration.download", "mof downloaded", false, ""},
	}
	for _, c := range cases {
		sev, ok := sensitiveSecurityNotification(c.action, c.details)
		if ok != c.sensitive {
			t.Errorf("sensitiveSecurityNotification(%q, %q) sensitive=%v, want %v", c.action, c.details, ok, c.sensitive)
			continue
		}
		if ok && sev != c.severity {
			t.Errorf("sensitiveSecurityNotification(%q, %q) severity=%q, want %q", c.action, c.details, sev, c.severity)
		}
	}
}

func TestSecurityNotificationDedupAndAcknowledge(t *testing.T) {
	database := setupSecurityNotifDB(t)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// New incident.
	if err := InsertOrBumpSecurityNotification(database, "sqlite", "agent.overwrite", "agent", "node:a1", "high", "overwrite a1", now); err != nil {
		t.Fatalf("insert: %v", err)
	}
	assertOpenCount(t, database, 1)

	// Same incident again -> dedup/bump, not a new row.
	now2 := now.Add(time.Minute)
	if err := InsertOrBumpSecurityNotification(database, "sqlite", "agent.overwrite", "agent", "node:a1", "high", "overwrite a1", now2); err != nil {
		t.Fatalf("insert dedup: %v", err)
	}
	assertOpenCount(t, database, 1)

	// A different incident -> second notification.
	if err := InsertOrBumpSecurityNotification(database, "sqlite", "agent.collision", "agent", "node:a2", "high", "collision a2", now2); err != nil {
		t.Fatalf("insert collision: %v", err)
	}
	assertOpenCount(t, database, 2)

	// List should show the bumped occurrence_count on the overwrite.
	items, err := ListSecurityNotifications(database, SecurityNotificationFilter{Status: NotificationStatusOpen})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 open notifications, got %d", len(items))
	}
	// Find the overwrite one (occurrence_count == 2).
	var overwriteID int64
	for _, n := range items {
		if n.Action == "agent.overwrite" {
			overwriteID = n.ID
			if n.OccurrenceCount != 2 {
				t.Fatalf("expected occurrence_count 2, got %d", n.OccurrenceCount)
			}
		}
	}
	if overwriteID == 0 {
		t.Fatalf("overwrite notification not found in list")
	}

	// Acknowledge the overwrite.
	n, err := SetSecurityNotificationStatus(database, overwriteID, NotificationStatusAcknowledged, "admin@example.com", now2)
	if err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 row affected, got %d", n)
	}
	assertOpenCount(t, database, 1) // only the collision remains open

	// A new occurrence of the acknowledged incident resurfaces (reopens).
	if err := InsertOrBumpSecurityNotification(database, "sqlite", "agent.overwrite", "agent", "node:a1", "high", "overwrite a1", now2); err != nil {
		t.Fatalf("insert after acknowledge: %v", err)
	}
	assertOpenCount(t, database, 2)

	// The collision can be reopened after being acknowledged.
	n, err = SetSecurityNotificationStatus(database, overwriteID, NotificationStatusOpen, "admin@example.com", now2)
	if err != nil || n != 1 {
		t.Fatalf("reopen: %v, rows=%d", err, n)
	}
}

// TestListSecurityNotifications_NullColumns is a regression test for rows where
// nullable columns (actor, target, severity, details) are NULL. The insert uses
// nullIfEmpty, so legacy rows can carry NULL; scanning them straight into a
// string used to fail with "converting NULL to string is unsupported", which
// surfaced as a 500 on /api/v1/notifications and /summary.
func TestListSecurityNotifications_NullColumns(t *testing.T) {
	database := setupSecurityNotifDB(t)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	if _, err := database.Exec(
		`INSERT INTO security_notifications
			(fingerprint, action, target, actor, severity, details, status, occurrence_count, first_seen, last_seen, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
		"fp-null", "agent.reregistration", nil, nil, nil, "mode=deny outcome=denied",
		NotificationStatusOpen, formatDBTime(now), formatDBTime(now), formatDBTime(now), formatDBTime(now)); err != nil {
		t.Fatalf("insert null actor: %v", err)
	}

	items, err := ListSecurityNotifications(database, SecurityNotificationFilter{Status: NotificationStatusOpen})
	if err != nil {
		t.Fatalf("ListSecurityNotifications with NULL columns: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 notification, got %d", len(items))
	}
	if items[0].Actor != "" || items[0].Target != "" || items[0].Severity != "" {
		t.Fatalf("expected empty nullable fields, got actor=%q target=%q severity=%q", items[0].Actor, items[0].Target, items[0].Severity)
	}
}

func assertOpenCount(t *testing.T, database *sql.DB, want int) {
	t.Helper()
	got, err := CountOpenSecurityNotifications(database)
	if err != nil {
		t.Fatalf("count open: %v", err)
	}
	if got != want {
		t.Fatalf("open count = %d, want %d", got, want)
	}
}
