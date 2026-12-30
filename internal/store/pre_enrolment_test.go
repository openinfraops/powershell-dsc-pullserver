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
	for name, want := range map[string]string{"new01": "TEMP-1", "NEW01": "TEMP-1", "TRASH01": "TEMP-3", "nobody": "",
		// An active node has the name, whatever the case.
		"live01": "ignored", "LIVE01": "ignored", "case01": "ignored", "CASE01": "ignored",
		// Two pre-enrolments: the exact name comes first.
		"two01": "TEMP-5", "TWO01": "TEMP-6"} {
		got, err := FindPreEnrolment(db, name)
		switch want {
		case "ignored":
			if got != "" || !errors.Is(err, ErrPreEnrolmentIgnored) {
				t.Errorf("%s: %q (%v), want an ignored pre-enrolment", name, got, err)
			}
		case "":
			if got != "" || !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("%s: %q (%v), want none", name, got, err)
			}
		default:
			if got != want || err != nil {
				t.Errorf("%s: %q (%v), want %q", name, got, err, want)
			}
		}
	}
}
