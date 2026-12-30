package store

import (
	"database/sql"
	"testing"
)

const cleanupNodeTables = `CREATE TABLE agents (agent_id TEXT, node_name TEXT, deleted_at TIMESTAMP, applied_config_checksum TEXT, reencrypted_checksum TEXT, reencrypted_from TEXT); CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT)`

func TestPruneOldConfigurationVersionsKeepsActiveAndRecentHistory(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)

	for _, statement := range []string{
		cleanupNodeTables,
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, original_name TEXT, previous_id INTEGER, upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP, uploaded_by TEXT NOT NULL, mof_file BLOB NOT NULL, mof_sha256 TEXT NULL, last_usage TIMESTAMP NULL)`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	// Base 'app': active version + 5 historical versions.
	// Base 'web': active version + 2 historical versions.
	rows := []struct {
		name, original, uploadDate string
	}{
		{"app", "app", "2026-01-01 00:00:00"}, // active
		{"app-20260101_000000.000", "app", "2026-01-02 00:00:00"},
		{"app-20260102_000000.000", "app", "2026-01-03 00:00:00"},
		{"app-20260103_000000.000", "app", "2026-01-04 00:00:00"},
		{"app-20260104_000000.000", "app", "2026-01-05 00:00:00"},
		{"app-20260105_000000.000", "app", "2026-01-06 00:00:00"},
		{"web", "web", "2026-02-01 00:00:00"}, // active
		{"web-20260101_000000.000", "web", "2026-02-02 00:00:00"},
		{"web-20260102_000000.000", "web", "2026-02-03 00:00:00"},
	}
	for _, r := range rows {
		if _, err := database.Exec(`INSERT INTO configuration_model (name, original_name, upload_date, uploaded_by, mof_file) VALUES (?, ?, ?, 'tester', ?)`, r.name, r.original, r.uploadDate, []byte("mof")); err != nil {
			t.Fatal(err)
		}
	}

	// maxKeep=3 => keep the active version + the 2 most recent historical versions per base.
	pruned, err := PruneOldConfigurationVersions(database, 3)
	if err != nil {
		t.Fatalf("PruneOldConfigurationVersions: %v", err)
	}
	// 'app': app-3, app-2, app-1 deleted (3). 'web': none (only 2 historical versions).
	if pruned != 3 {
		t.Fatalf("pruned = %d, want 3", pruned)
	}

	var remaining int
	if err := database.QueryRow(`SELECT COUNT(*) FROM configuration_model`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	// 9 inserted - 3 deleted = 6 remaining.
	if remaining != 6 {
		t.Fatalf("remaining = %d, want 6", remaining)
	}

	// The active version must always be present.
	var activeCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM configuration_model WHERE original_name = name`).Scan(&activeCount); err != nil {
		t.Fatal(err)
	}
	if activeCount != 2 {
		t.Fatalf("active count = %d, want 2", activeCount)
	}

	// The historical versions kept for 'app' must be app-5 and app-4.
	var kept []string
	rows2, err := database.Query(`SELECT name FROM configuration_model WHERE original_name = 'app' AND name <> original_name ORDER BY upload_date DESC`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows2.Close()
	for rows2.Next() {
		var n string
		if err := rows2.Scan(&n); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, n)
	}
	if len(kept) != 2 || kept[0] != "app-20260105_000000.000" || kept[1] != "app-20260104_000000.000" {
		t.Fatalf("kept histories = %v, want the two latest", kept)
	}
}

func TestPruneOldConfigurationVersionsUnlinksPreviousIDChain(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)

	// Enables the self-referencing foreign key constraint (as on MSSQL) to
	// verify that unlinking previous_id makes the DELETE possible.
	if _, err := database.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(cleanupNodeTables); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TABLE configuration_model (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		original_name TEXT,
		previous_id INTEGER,
		upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		uploaded_by TEXT NOT NULL,
		mof_file BLOB NOT NULL,
		mof_sha256 TEXT NULL,
		last_usage TIMESTAMP NULL,
		FOREIGN KEY (previous_id) REFERENCES configuration_model(id)
	)`); err != nil {
		t.Fatal(err)
	}

	// Version chain for base 'app': the active version (name==original_name)
	// plus 5 historical versions, each pointing to the previous one via previous_id.
	rows := []struct {
		id                         int
		name, original, uploadDate string
	}{
		{1, "app", "app", "2026-01-01 00:00:00"},                     // active, previous_id NULL
		{2, "app-20260101_000000.000", "app", "2026-01-02 00:00:00"}, // previous_id = 1
		{3, "app-20260102_000000.000", "app", "2026-01-03 00:00:00"}, // previous_id = 2
		{4, "app-20260103_000000.000", "app", "2026-01-04 00:00:00"}, // previous_id = 3
		{5, "app-20260104_000000.000", "app", "2026-01-05 00:00:00"}, // previous_id = 4
		{6, "app-20260105_000000.000", "app", "2026-01-06 00:00:00"}, // previous_id = 5
	}
	for _, r := range rows {
		var prev interface{}
		if r.id > 1 {
			prev = r.id - 1
		}
		if _, err := database.Exec(`INSERT INTO configuration_model (id, name, original_name, previous_id, upload_date, uploaded_by, mof_file) VALUES (?, ?, ?, ?, ?, 'tester', ?)`, r.id, r.name, r.original, prev, r.uploadDate, []byte("mof")); err != nil {
			t.Fatal(err)
		}
	}

	// maxKeep=3 => keep the active version + app-5 + app-4; delete app-3, app-2, app-1.
	pruned, err := PruneOldConfigurationVersions(database, 3)
	if err != nil {
		t.Fatalf("PruneOldConfigurationVersions: %v", err)
	}
	if pruned != 3 {
		t.Fatalf("pruned = %d, want 3", pruned)
	}

	// The kept version that pointed to a deleted node (app-4 -> app-3) must have
	// its previous_id reset to NULL; the remaining chain must be intact.
	var keptPreviousIDs map[int]*int = map[int]*int{}
	rows2, err := database.Query(`SELECT id, previous_id FROM configuration_model WHERE original_name = 'app' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows2.Close()
	for rows2.Next() {
		var id int
		var prev sql.NullInt64
		if err := rows2.Scan(&id, &prev); err != nil {
			t.Fatal(err)
		}
		var p *int
		if prev.Valid {
			v := int(prev.Int64)
			p = &v
		}
		keptPreviousIDs[id] = p
	}

	// Only the active version, app-5 and app-4 remain.
	if len(keptPreviousIDs) != 3 {
		t.Fatalf("kept %d rows, want 3: %v", len(keptPreviousIDs), keptPreviousIDs)
	}
	if _, ok := keptPreviousIDs[1]; !ok {
		t.Fatalf("active (id=1) missing: %v", keptPreviousIDs)
	}
	if _, ok := keptPreviousIDs[6]; !ok {
		t.Fatalf("app-5 (id=6) missing: %v", keptPreviousIDs)
	}
	// app-4 (id=5) is kept but must no longer point to app-3 (deleted).
	if v := keptPreviousIDs[5]; v != nil {
		t.Fatalf("app-4 previous_id = %d, want NULL (unlinked)", *v)
	}
	// app-5 (id=6) must still point to app-4 (id=5): remaining chain intact.
	if v := keptPreviousIDs[6]; v == nil || *v != 5 {
		t.Fatalf("app-5 previous_id = %v, want 5", keptPreviousIDs[6])
	}
}

func TestPruneOldConfigurationVersionsMaxKeepOneKeepsOnlyActive(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)

	if _, err := database.Exec(cleanupNodeTables); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, original_name TEXT, previous_id INTEGER, upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP, uploaded_by TEXT NOT NULL, mof_file BLOB NOT NULL, mof_sha256 TEXT NULL, last_usage TIMESTAMP NULL)`); err != nil {
		t.Fatal(err)
	}

	for _, r := range []struct{ name, original, uploadDate string }{
		{"app", "app", "2026-01-01 00:00:00"},
		{"app-20260101_000000.000", "app", "2026-01-02 00:00:00"},
		{"app-20260102_000000.000", "app", "2026-01-03 00:00:00"},
	} {
		if _, err := database.Exec(`INSERT INTO configuration_model (name, original_name, upload_date, uploaded_by, mof_file) VALUES (?, ?, ?, 'tester', ?)`, r.name, r.original, r.uploadDate, []byte("mof")); err != nil {
			t.Fatal(err)
		}
	}

	pruned, err := PruneOldConfigurationVersions(database, 1)
	if err != nil {
		t.Fatalf("PruneOldConfigurationVersions: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("pruned = %d, want 2", pruned)
	}

	var remaining int
	if err := database.QueryRow(`SELECT COUNT(*) FROM configuration_model`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("remaining = %d, want 1 (only active)", remaining)
	}
}
