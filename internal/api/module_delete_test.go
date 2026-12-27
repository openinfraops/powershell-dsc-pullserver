package api

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func TestModuleDeleteHandler_RefusesModuleInUse(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	token := "admin-test-token"
	sum := sha256.Sum256([]byte(token))
	for _, stmt := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, is_active BOOLEAN)`,
		`CREATE TABLE user_api_tokens (user_id INTEGER, token_sha256 TEXT, is_active INTEGER, revoked_at TIMESTAMP)`,
		`CREATE TABLE modules (id INTEGER PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL)`,
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, original_name TEXT, mof_file BLOB NOT NULL)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("schema: %v", err)
		}
	}
	if _, err := db.Exec(`INSERT INTO users (id, role, is_active) VALUES (1, 'admin', 1)`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO user_api_tokens (user_id, token_sha256, is_active) VALUES (1, ?, 1)`, fmt.Sprintf("%x", sum)); err != nil {
		t.Fatalf("insert token: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO modules (id, name, version) VALUES (7, 'cChoco', '2.6.0.0')`); err != nil {
		t.Fatalf("insert module: %v", err)
	}
	// PowerShell 7 can write ModuleVersion before ModuleName.
	inUse := []byte("instance of cChocoSource as $r1\n{\n ModuleVersion = \"2.6.0.0\";\n ModuleName = \"cChoco\";\n};\n")
	if _, err := db.Exec(`INSERT INTO configuration_model (name, original_name, mof_file) VALUES ('web', 'web', ?)`, inUse); err != nil {
		t.Fatalf("insert configuration: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/modules?id=7", nil)
	req.Header.Set("Authorization", "Token "+token)
	rec := httptest.NewRecorder()
	ModuleDeleteHandler(db)(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("code = %d, want %d (body=%q)", rec.Code, http.StatusConflict, rec.Body.String())
	}
	var name string
	if err := db.QueryRow(`SELECT name FROM modules WHERE id = 7`).Scan(&name); err != nil {
		t.Fatalf("module was deleted despite being in use: %v", err)
	}
}
