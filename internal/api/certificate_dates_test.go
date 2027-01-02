package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The end date of a certificate is stored as text. SQL Server reads a text as a DATETIME
// with the language of the login: in French, the day and the month are swapped, and a day
// after the 12th gives NULL. The CI runs the TestMSSQL_ tests with an English and with a
// French login.

func TestCertificateDates(t *testing.T) { checkCertificateDates(t, testutil.SetupReregServerDB(t)) }

func TestMSSQL_CertificateDates(t *testing.T) {
	checkCertificateDates(t, testutil.SetupMSSQLReregServerDB(t))
}

// checkCertificateDates verifies that each stored form is read as the right date.
func checkCertificateDates(t *testing.T, db *sql.DB) {
	t.Helper()
	driver := config.Current.Database.Driver
	placeholder, arg := "julianday(?)", func(d time.Time) any { return d.Format("2006-01-02 15:04:05") }
	if store.IsMSSQL(driver) {
		placeholder, arg = "?", func(d time.Time) any { return d }
	}
	expr := certNotAfterExpr(driver)
	for text, want := range map[string]time.Time{
		"2026-12-29 17:40:14":  time.Date(2026, 12, 29, 17, 40, 14, 0, time.UTC),
		"2026-12-29T17:40:14Z": time.Date(2026, 12, 29, 17, 40, 14, 0, time.UTC),
		"2027-03-05 08:00:00":  time.Date(2027, 3, 5, 8, 0, 0, 0, time.UTC),
		"2027-03-05T08:00:00Z": time.Date(2027, 3, 5, 8, 0, 0, 0, time.UTC),
	} {
		testutil.MustExec(t, db, `DELETE FROM agents`)
		testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, certificate_notafter) VALUES ('n1', 'NODE1', ?)`, text)
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM agents WHERE "+expr+" > "+placeholder+" AND "+expr+" < "+placeholder,
			arg(want.Add(-2*time.Second)), arg(want.Add(2*time.Second))).Scan(&n); err != nil {
			t.Fatalf("read %q: %v", text, err)
		}
		if n != 1 {
			t.Errorf("%q is not read as %s", text, want.Format(time.RFC3339))
		}
	}
}

func TestExpiredCertificatesAreCounted(t *testing.T) {
	checkExpiredCertificatesAreCounted(t, testutil.SetupReregServerDB(t))
}

func TestMSSQL_ExpiredCertificatesAreCounted(t *testing.T) {
	checkExpiredCertificatesAreCounted(t, testutil.SetupMSSQLReregServerDB(t))
}

// checkExpiredCertificatesAreCounted verifies the counter and the filter of the Nodes page.
func checkExpiredCertificatesAreCounted(t *testing.T, db *sql.DB) {
	t.Helper()
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, certificate_notafter) VALUES ('n1', 'EXPIRED', '2020-12-29T17:40:14Z'), ('n2', 'VALID', '2999-12-29T17:40:14Z')`)

	rec := httptest.NewRecorder()
	GetAgentsHandler(db)(rec, httptest.NewRequest(http.MethodGet, "/api/v1/agents?stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("stats: status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var stats map[string]int
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats["certs_expired"] != 1 {
		t.Errorf("certs_expired = %d, want 1", stats["certs_expired"])
	}

	query, args, err := buildAgentsCSVQuery(httptest.NewRequest(http.MethodGet, "/api/v1/agents/export?cert_at_risk=true", nil))
	if err != nil {
		t.Fatalf("export query: %v", err)
	}
	from := strings.Index(query, " FROM agents")
	if from < 0 {
		t.Fatalf("unexpected export query: %s", query)
	}
	var names []string
	rows, err := db.Query("SELECT node_name"+query[from:], args...)
	if err != nil {
		t.Fatalf("nodes at risk: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("nodes at risk: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("nodes at risk: %v", err)
	}
	if len(names) != 1 || names[0] != "EXPIRED" {
		t.Errorf("nodes at risk = %v, want [EXPIRED]", names)
	}
}
