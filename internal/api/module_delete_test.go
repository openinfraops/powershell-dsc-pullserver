package api

import (
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

func TestFindConfigsUsingModule(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, original_name TEXT, mof_file BLOB NOT NULL)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	mofV2 := []byte("instance of cChocoSource as $r1\n{\n ModuleName = \"cChoco\";\n ModuleVersion = \"2.6.0.0\";\n};\n")
	mofV1 := []byte("instance of cChocoSource as $r1\n{\n ModuleName = \"cChoco\";\n ModuleVersion = \"1.0.0.0\";\n};\n")
	// Current config uses 2.6.0.0; historical config (name != original_name) used 1.0.0.0.
	if _, err := db.Exec(`INSERT INTO configuration_model (name, original_name, mof_file) VALUES ('web', 'web', ?), ('web-old', 'web', ?)`, mofV2, mofV1); err != nil {
		t.Fatalf("insert: %v", err)
	}

	used, err := findConfigsUsingModule(db, "cChoco", "2.6.0.0")
	if err != nil {
		t.Fatalf("findConfigsUsingModule: %v", err)
	}
	if len(used) != 1 || used[0] != "web" {
		t.Fatalf("got %v, want [web]", used)
	}

	oldUsed, err := findConfigsUsingModule(db, "cChoco", "1.0.0.0")
	if err != nil {
		t.Fatalf("findConfigsUsingModule old: %v", err)
	}
	if len(oldUsed) != 0 {
		t.Fatalf("expected historical version to be ignored, got %v", oldUsed)
	}
}
