package store

import (
	"database/sql"
	"testing"
)

func TestRolloutConsoleOnly(t *testing.T) { checkRolloutConsoleOnly(t, setupRolloutDB(t)) }

func checkRolloutConsoleOnly(t *testing.T, db *sql.DB) {
	t.Helper()
	want := func(when string, want bool) {
		t.Helper()
		if on, err := RolloutConsoleOnly(db); err != nil || on != want {
			t.Fatalf("%s: %v (%v), want %v", when, on, err, want)
		}
	}
	want("new database", false)
	for _, on := range []bool{true, false} {
		if err := SetRolloutConsoleOnly(db, on); err != nil {
			t.Fatal(err)
		}
		want("after a change", on)
	}
}
