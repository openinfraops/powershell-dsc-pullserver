package store

import (
	"database/sql"
	"regexp"
	"testing"
)

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestNodeIdentity(t *testing.T) { checkNodeIdentity(t, setupRolloutDB(t)) }

// checkNodeIdentity verifies that each new node gets its own internal_dsc_id.
func checkNodeIdentity(t *testing.T, db *sql.DB) {
	t.Helper()
	rc3Exec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('id-1', 'N1', 'Success'), ('id-2', 'N2', 'Success')`)
	rc3Exec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('id-3', 'N3', 'Success')`)
	wantIdentities(t, db, 3)
}

func wantIdentities(t *testing.T, db *sql.DB, nodes int) {
	t.Helper()
	rows, err := db.Query(`SELECT agent_id, COALESCE(internal_dsc_id, '') FROM agents`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var agent, id string
		if err := rows.Scan(&agent, &id); err != nil {
			t.Fatal(err)
		}
		if !uuidV4.MatchString(id) || seen[id] {
			t.Errorf("%s: internal_dsc_id %q is not a new UUID", agent, id)
		}
		seen[id] = true
	}
	if len(seen) != nodes {
		t.Errorf("%d identities, want %d", len(seen), nodes)
	}
}

// The nodes that exist before the update get an identity too.
func TestUpgrade_ExistingNodesGetAnIdentity(t *testing.T) {
	db := buildLegacyUpgradeDBCanonical(t)
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name) VALUES ('upgraded-1', 'U1'), ('upgraded-2', 'U2')`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	wantIdentities(t, db, countTableRows(t, db, "agents"))
}
