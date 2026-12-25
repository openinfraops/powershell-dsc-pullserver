package store

import (
	"strings"
	"testing"
)

// TestDialect_NowAndPage verifies OPT3/F21: the Dialect interface renders the
// correct "now" expression and pagination for both dialects, so a query builder
// is exercised the same way on SQL Server and SQLite and cannot drift.
func TestDialect_NowAndPage(t *testing.T) {
	sqlite := For("sqlite")
	mssql := For("mssql")

	if got := sqlite.Now(); got != "CURRENT_TIMESTAMP" {
		t.Fatalf("sqlite Now() = %q, want CURRENT_TIMESTAMP", got)
	}
	if got := mssql.Now(); got != "SYSUTCDATETIME()" {
		t.Fatalf("mssql Now() = %q, want SYSUTCDATETIME()", got)
	}

	base := "SELECT id FROM agents ORDER BY node_name"
	args := []any{}

	q, args := sqlite.Page(base, 10, 20, args)
	if !strings.Contains(q, "LIMIT ?") || !strings.Contains(q, "OFFSET ?") {
		t.Fatalf("sqlite Page() = %q, want LIMIT ? OFFSET ?", q)
	}
	if len(args) != 2 || args[0] != 10 || args[1] != 20 {
		t.Fatalf("sqlite Page() args = %v, want [10 20]", args)
	}

	args = []any{}
	q, args = mssql.Page(base, 10, 20, args)
	if !strings.Contains(q, "OFFSET ? ROWS FETCH NEXT ? ROWS ONLY") {
		t.Fatalf("mssql Page() = %q, want OFFSET ? ROWS FETCH NEXT ? ROWS ONLY", q)
	}
	if len(args) != 2 || args[0] != 20 || args[1] != 10 {
		t.Fatalf("mssql Page() args = %v, want [20 10] (offset first, then limit)", args)
	}

	// Page() with no limit is a no-op on both dialects.
	if q, _ := sqlite.Page(base, 0, 0, args); q != base {
		t.Fatalf("sqlite Page(limit=0) changed the query: %q", q)
	}
	if q, _ := mssql.Page(base, 0, 0, args); q != base {
		t.Fatalf("mssql Page(limit=0) changed the query: %q", q)
	}
}
