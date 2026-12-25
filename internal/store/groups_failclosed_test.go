package store

// Fail-closed discipline for the quarantine/orphan management lists and counts.
//
// The decision-serving paths use AgentQuarantineState (fail-closed, F9). These
// live list/count helpers previously used the fail-open IsAgentQuarantined /
// IsAgentOrphaned predicates, which swallow a real database error and silently
// under-report the "Quarantine" / "Orphaned" group (a management/UI inaccuracy,
// not a gate-opening path). This test proves they now surface a database error.

import (
	"testing"
)

// TestQuarantineManagementListsFailClosed verifies that the quarantine/orphan
// list and count helpers return an error on a real database error instead of
// swallowing it. The error is forced by storing a non-boolean TEXT in
// dsc_settings.quarantine_enabled, which makes the Scan into a bool fail.
func TestQuarantineManagementListsFailClosed(t *testing.T) {
	db := openTestSQLite(t)
	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	mustExecUpgrade(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('a1', 'node-1')`)
	// Force a real DB error on the quarantine read: an INTEGER column accepting a
	// non-boolean TEXT makes the Scan into a bool fail.
	mustExecUpgrade(t, db, `UPDATE dsc_settings SET quarantine_enabled = ? WHERE id = 1`, "not-a-bool")

	cases := []struct {
		name string
		fn   func() error
	}{
		{"ListQuarantinedAgentIDs", func() error { _, err := ListQuarantinedAgentIDs(db); return err }},
		{"CountQuarantinedAgents", func() error { _, err := CountQuarantinedAgents(db); return err }},
		{"ListQuarantinedAgents", func() error { _, err := ListQuarantinedAgents(db); return err }},
		{"ListOrphanedAgentIDs", func() error { _, err := ListOrphanedAgentIDs(db); return err }},
		{"CountOrphanedAgents", func() error { _, err := CountOrphanedAgents(db); return err }},
		{"ListOrphanedAgents", func() error { _, err := ListOrphanedAgents(db); return err }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.fn(); err == nil {
				t.Fatalf("%s must fail closed on a database error (return an error)", c.name)
			}
		})
	}
}
