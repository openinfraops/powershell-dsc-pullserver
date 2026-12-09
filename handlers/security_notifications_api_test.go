package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	internaldb "github.com/openinfraops/powershell-dsc-pullserver/internal/db"
)

// setupSecurityNotifAPIDB creates an in-memory SQLite DB with the tables needed
// by the security-notification API: users + tokens (auth), audit (source of the
// generated notifications), security_notifications and error_groups (for the
// summary's open_errors count).
func setupSecurityNotifAPIDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", uniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	stmts := []string{
		`CREATE TABLE audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_email TEXT,
			action TEXT,
			target TEXT,
			details TEXT,
			before_value TEXT,
			after_value TEXT,
			ip_address TEXT,
			created_at TIMESTAMP
		)`,
		`CREATE TABLE error_groups (
			fingerprint TEXT PRIMARY KEY,
			category TEXT,
			resource_type TEXT,
			sample_message TEXT,
			first_seen TIMESTAMP,
			last_seen TIMESTAMP,
			first_config_version TEXT,
			status TEXT DEFAULT 'open',
			status_changed_by TEXT,
			status_changed_at TIMESTAMP,
			note TEXT,
			last_alerted_at TIMESTAMP,
			archived INTEGER DEFAULT 0
		)`,
		`CREATE TABLE error_occurrences (
			fingerprint TEXT,
			node_id TEXT,
			first_seen TIMESTAMP,
			last_seen TIMESTAMP,
			count INTEGER DEFAULT 1,
			last_report_id INTEGER,
			PRIMARY KEY (fingerprint, node_id)
		)`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("setup table: %v", err)
		}
	}
	if err := internaldb.EnsureSecurityNotificationsSchema(database, "sqlite"); err != nil {
		t.Fatalf("ensure security notifications schema: %v", err)
	}
	return database
}

func TestSecurityNotificationsGeneratedFromAudit(t *testing.T) {
	database := setupSecurityNotifAPIDB(t)
	injectShared(t, database, false)

	// A sensitive audit action materializes an open security notification.
	if err := internaldb.InsertAudit(database, "sqlite", "node:a1", "agent.overwrite", "agent",
		"Identity overwrite for node_name=n1 agent_id=a1: certificate thumbprint changed A -> B (registration_type=renewal)", "10.0.0.1"); err != nil {
		t.Fatalf("insert audit (overwrite): %v", err)
	}
	// A denied re-registration also surfaces a notification.
	if err := internaldb.InsertAudit(database, "sqlite", "node:a2", "agent.reregistration", "agent",
		"Reregistration policy for node_name=n2 agent_id=a2: mode=deny outcome=denied certificate_thumbprint A -> B", "10.0.0.2"); err != nil {
		t.Fatalf("insert audit (rereg): %v", err)
	}
	// A benign audit action must NOT create a notification.
	if err := internaldb.InsertAudit(database, "sqlite", "node:a3", "configuration.download", "configuration_model",
		"Configuration (MOF) downloaded", "10.0.0.3"); err != nil {
		t.Fatalf("insert audit (download): %v", err)
	}

	got, err := internaldb.CountOpenSecurityNotifications(database)
	if err != nil {
		t.Fatalf("count open: %v", err)
	}
	if got != 2 {
		t.Fatalf("expected 2 open security notifications, got %d", got)
	}
}

func TestSecurityNotificationSummaryHandler(t *testing.T) {
	database := setupSecurityNotifAPIDB(t)
	injectShared(t, database, false)
	token := seedAPIToken(t, database, "admin")

	// One open error group.
	if _, err := database.Exec(`INSERT INTO error_groups
		(fingerprint, category, resource_type, sample_message, first_seen, last_seen, first_config_version, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"fp1", "Configuration", "WebServer", "Sample error message",
		"2026-12-01 10:00:00", "2026-12-01 10:00:00", "v1", "open"); err != nil {
		t.Fatalf("seed error group: %v", err)
	}
	// One open security notification.
	if _, err := database.Exec(`INSERT INTO security_notifications
		(fingerprint, action, target, actor, severity, details, status, occurrence_count, first_seen, last_seen, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 'open', 1, ?, ?, ?, ?)`,
		"fps1", "login.failed", "users", "admin@x", "medium", "Failed login attempt", "2026-12-01 10:00:00", "2026-12-01 10:00:00", "2026-12-01 10:00:00", "2026-12-01 10:00:00"); err != nil {
		t.Fatalf("seed notification: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/notifications/summary", nil)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	SecurityNotificationSummaryHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var out map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["open_errors"].(float64) != 1 {
		t.Fatalf("open_errors = %v, want 1", out["open_errors"])
	}
	if out["open_security"].(float64) != 1 {
		t.Fatalf("open_security = %v, want 1", out["open_security"])
	}
	security, ok := out["security"].([]interface{})
	if !ok || len(security) != 1 {
		t.Fatalf("expected 1 security item in summary, got %#v", out["security"])
	}
	errors, ok := out["errors"].([]interface{})
	if !ok || len(errors) != 1 {
		t.Fatalf("expected 1 error group in summary, got %#v", out["errors"])
	}
}

func TestSecurityNotificationListAndAcknowledge(t *testing.T) {
	database := setupSecurityNotifAPIDB(t)
	injectShared(t, database, false)
	token := seedAPIToken(t, database, "admin")

	// Seed an open notification.
	if _, err := database.Exec(`INSERT INTO security_notifications
		(fingerprint, action, target, actor, severity, details, status, occurrence_count, first_seen, last_seen, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 'open', 3, ?, ?, ?, ?)`,
		"fps1", "agent.collision", "agent", "node:a1", "high", "Name collision", "2026-12-01 09:00:00", "2026-12-01 09:00:00", "2026-12-01 09:00:00", "2026-12-01 09:00:00"); err != nil {
		t.Fatalf("seed notification: %v", err)
	}

	// List (open only).
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/notifications?status=open", nil)
	listReq.Header.Set("Authorization", "Token "+token)
	listRec := httptest.NewRecorder()
	SecurityNotificationListHandler(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list expected 200, got %d (body: %s)", listRec.Code, listRec.Body.String())
	}
	var listOut map[string]interface{}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listOut); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	items := listOut["notifications"].([]interface{})
	if len(items) != 1 {
		t.Fatalf("expected 1 item in list, got %d", len(items))
	}
	first := items[0].(map[string]interface{})
	id := int64(first["id"].(float64))
	if first["occurrence_count"].(float64) != 3 {
		t.Fatalf("occurrence_count = %v, want 3", first["occurrence_count"])
	}

	// Acknowledge.
	ackReq := httptest.NewRequest(http.MethodPut, "/api/v1/notifications/"+jsonInt(id), nil)
	ackReq.SetPathValue("id", jsonInt(id))
	ackReq.Header.Set("Authorization", "Token "+token)
	ackRec := httptest.NewRecorder()
	SecurityNotificationAcknowledgeHandler(ackRec, ackReq)
	if ackRec.Code != http.StatusOK {
		t.Fatalf("acknowledge expected 200, got %d (body: %s)", ackRec.Code, ackRec.Body.String())
	}

	got, err := internaldb.CountOpenSecurityNotifications(database)
	if err != nil {
		t.Fatalf("count open after ack: %v", err)
	}
	if got != 0 {
		t.Fatalf("expected 0 open after acknowledge, got %d", got)
	}
}
