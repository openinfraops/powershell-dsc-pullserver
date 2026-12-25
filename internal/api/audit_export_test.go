package api

import (
	"encoding/json"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestAuditExportJSONHandler covers the bulk JSON export (gap #9 of #95): it
// verifies the endpoint returns a valid JSON array of audit entries, including
// the structured before/after values (gap #7), and that the `after_id` cursor
// filters to rows with a greater id (incremental consumption).
func TestAuditExportJSONHandler(t *testing.T) {
	database := newAuditTestDB(t)

	seed := func(email, action, details, before, after string) int64 {
		t.Helper()
		res, err := database.Exec(
			`INSERT INTO audit (user_email, action, target, details, before_value, after_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			email, action, "agent", details, before, after, "10.0.0.1", "2026-11-27 10:00:00")
		if err != nil {
			t.Fatalf("seed audit: %v", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatalf("last id: %v", err)
		}
		return id
	}

	seed("admin@example.com", "tag.set", "Set tag environment=prod on agent a1 (previous: dev)", "dev", "prod")
	seed("admin@example.com", "tag.delete", "Delete tag environment on agent a1", "prod", "(removed)")

	// Inject the shared DB / app config, then restore on cleanup.
	testutil.InjectShared(t, database, false)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit/export/json", nil)
	rec := httptest.NewRecorder()
	AuditExportJSONHandler(store.NewAuditStore(database, ""))(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var entries []auditExportJSONEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil {
		t.Fatalf("unmarshal export: %v (body: %s)", err, rec.Body.String())
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].Action != "tag.set" || entries[0].BeforeValue != "dev" || entries[0].AfterValue != "prod" {
		t.Fatalf("unexpected first entry: %+v", entries[0])
	}
	if entries[1].Action != "tag.delete" || entries[1].AfterValue != "(removed)" {
		t.Fatalf("unexpected second entry: %+v", entries[1])
	}

	// Incremental cursor: request only rows with id > the first row id.
	cursorReq := httptest.NewRequest(http.MethodGet, "/api/v1/audit/export/json?after_id="+jsonInt(entries[0].ID), nil)
	cursorRec := httptest.NewRecorder()
	AuditExportJSONHandler(store.NewAuditStore(database, ""))(cursorRec, cursorReq)
	if cursorRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for after_id, got %d", cursorRec.Code)
	}
	var cursorEntries []auditExportJSONEntry
	if err := json.Unmarshal(cursorRec.Body.Bytes(), &cursorEntries); err != nil {
		t.Fatalf("unmarshal cursor export: %v", err)
	}
	if len(cursorEntries) != 1 || cursorEntries[0].ID != entries[1].ID {
		t.Fatalf("expected only the row after the cursor, got %+v", cursorEntries)
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
