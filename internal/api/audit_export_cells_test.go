package api

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The name typed at a failed sign-in goes to the audit: in the export, it must stay a text.

func TestAuditExportCells(t *testing.T) {
	checkAuditExportCells(t, testutil.SetupReregServerDB(t), "sqlite")
}

func TestMSSQL_AuditExportCells(t *testing.T) {
	checkAuditExportCells(t, testutil.SetupMSSQLReregServerDB(t), "mssql")
}

func checkAuditExportCells(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	w := httptest.NewRecorder()
	LoginHandler(db)(w, httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(`{"username":"=1+1","password":"x"}`)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	if err := store.InsertAudit(db, driver, "@user", "+action", "-target", "=details", ""); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	AuditExportCSVHandler(store.NewAuditStore(db, driver))(w, httptest.NewRequest(http.MethodGet, "/api/v1/audit/export", nil))
	rows := parseCSVBody(t, w.Body.String())
	if len(rows) < 3 {
		t.Fatalf("export = %q", rows)
	}
	found := 0
	for _, row := range rows[1:] {
		for _, cell := range row {
			if cell != "" && neutralCSVDangerousStart(cell[0]) {
				t.Errorf("cell %q of %q", cell, row)
			}
		}
		if row[0] == "'=1+1" || strings.Join(row[:4], " ") == "'@user '+action '-target '=details" {
			found++
		}
	}
	if found != 2 {
		t.Errorf("%d of the 2 entries found in %q", found, rows)
	}
}
