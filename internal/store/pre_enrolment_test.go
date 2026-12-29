package store

import (
	"database/sql"
	"errors"
	"testing"
)

func TestFindPreEnrolment(t *testing.T) { checkFindPreEnrolment(t, setupRolloutDB(t)) }

func checkFindPreEnrolment(t *testing.T, db *sql.DB) {
	t.Helper()
	rc3Exec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('TEMP-1', 'new01'), ('TEMP-2', 'live01'), ('live-1', 'live01'), ('TEMP-3', 'trash01'), ('trashed-1', 'trash01'), ('TEMP-4', 'case01'), ('live-4', 'CASE01'), ('TEMP-5', 'two01'), ('TEMP-6', 'TWO01')`)
	rc3Exec(t, db, `UPDATE agents SET deleted_at = '2026-01-01 00:00:00' WHERE agent_id = 'trashed-1'`)
	for name, want := range map[string]string{"new01": "TEMP-1", "NEW01": "TEMP-1", "live01": "TEMP-2", "TRASH01": "TEMP-3", "nobody": "",
		// A live node has the name, but the three are not written the same way.
		"LIVE01": "", "case01": "", "CASE01": "",
		// Two pre-enrolments: the exact name comes first.
		"two01": "TEMP-5", "TWO01": "TEMP-6"} {
		got, err := FindPreEnrolment(db, name)
		if got != want || (want == "" && !errors.Is(err, sql.ErrNoRows)) || (want != "" && err != nil) {
			t.Errorf("%s: %q (%v), want %q", name, got, err, want)
		}
	}
}
