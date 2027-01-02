package store_test

import (
	"database/sql"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// newAuditTestDB builds an audit table for the AuditStore tests.
func newAuditTestDB(t *testing.T) *sql.DB {
	t.Helper()
	database := testutil.SetupAgentsDB(t)
	if _, err := database.Exec(`CREATE TABLE audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_email TEXT,
		action TEXT,
		target TEXT,
		details TEXT,
		before_value TEXT,
		after_value TEXT,
		ip_address TEXT,
		created_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create audit: %v", err)
	}
	return database
}

// TestAuditStore_ListAndOptions exercises the read-only AuditStore paths
// (OPT6/F24): ListAudit filters/paginates by search and user, Options returns the
// distinct users/actions, and AgentAudit matches a node's history in the details.
func TestAuditStore_ListAndOptions(t *testing.T) {
	database := newAuditTestDB(t)
	seed := func(email, action, details string) {
		t.Helper()
		if _, err := database.Exec(`INSERT INTO audit (user_email, action, target, details, before_value, after_value, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			email, action, "agent", details, "before", "after", "10.0.0.1", "2026-11-27 10:00:00"); err != nil {
			t.Fatalf("seed audit: %v", err)
		}
	}
	seed("admin@example.com", "tag.set", "Set tag environment=prod on agent a1")
	seed("user@example.com", "tag.delete", "Delete tag environment on agent a2")

	s := store.NewAuditStore(database, "sqlite")

	items, total, filtered, err := s.ListAudit(store.AuditFilter{Limit: 20})
	if err != nil || total != 2 || filtered != 2 || len(items) != 2 {
		t.Fatalf("ListAudit: items=%d total=%d filtered=%d err=%v", len(items), total, filtered, err)
	}

	items, _, filtered, err = s.ListAudit(store.AuditFilter{Search: "tag.set", Limit: 20})
	if err != nil || filtered != 1 || len(items) != 1 || items[0].Action != "tag.set" {
		t.Fatalf("ListAudit search: items=%d filtered=%d err=%v", len(items), filtered, err)
	}

	items, _, filtered, err = s.ListAudit(store.AuditFilter{Users: []string{"admin@example.com"}, Limit: 20})
	if err != nil || filtered != 1 || len(items) != 1 {
		t.Fatalf("ListAudit users filter: items=%d filtered=%d err=%v", len(items), filtered, err)
	}

	users, actions, err := s.Options()
	if err != nil || len(users) != 2 || len(actions) != 2 {
		t.Fatalf("Options: users=%v actions=%v err=%v", users, actions, err)
	}

	hist, err := s.AgentAudit("a1", 100)
	if err != nil || len(hist) != 1 || hist[0].Action != "tag.set" {
		t.Fatalf("AgentAudit: %+v err=%v", hist, err)
	}
}
