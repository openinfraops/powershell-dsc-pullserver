package api

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"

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
	if _, err := db.Exec(`INSERT INTO configuration_model (name, original_name, mof_file) VALUES ('web', 'web', ?), ('web-20260101_000000.000', 'web', ?)`, mofV2, mofV1); err != nil {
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

	// Renamed by an update of 2.0.0, which left original_name as it was.
	if _, err := db.Exec(`UPDATE configuration_model SET name = 'web2' WHERE name = 'web'`); err != nil {
		t.Fatal(err)
	}
	used, err = findConfigsUsingModule(db, "cChoco", "2.6.0.0")
	if err != nil || len(used) != 1 || used[0] != "web2" {
		t.Fatalf("renamed configuration: got %v (%v), want [web2]", used, err)
	}
}

// moduleInstance is one instance of a MOF. An empty version is left out.
func moduleInstance(name, version string) string {
	s := "instance of cChocoSource as $r1\n{\n ModuleName = \"" + name + "\";\n"
	if version != "" {
		s += " ModuleVersion = \"" + version + "\";\n"
	}
	return s + "};\n"
}

// moduleDeleteDB returns a database with an administrator, whose API token is given,
// the module cChoco 2.6.0.0 (id 7) and the current configuration "web".
func moduleDeleteDB(t *testing.T, token, mof string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	sum := sha256.Sum256([]byte(token))
	for _, stmt := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, is_active BOOLEAN)`,
		`CREATE TABLE user_api_tokens (id INTEGER PRIMARY KEY, user_id INTEGER, token_sha256 TEXT, is_active INTEGER, revoked_at TIMESTAMP, expires_at TIMESTAMP, last_used_at TIMESTAMP)`,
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
	if _, err := db.Exec(`INSERT INTO user_api_tokens (user_id, token_sha256, is_active, expires_at) VALUES (1, ?, 1, ?)`, fmt.Sprintf("%x", sum), store.APITokenEnd(1)); err != nil {
		t.Fatalf("insert token: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO modules (id, name, version) VALUES (7, 'cChoco', '2.6.0.0')`); err != nil {
		t.Fatalf("insert module: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO configuration_model (name, original_name, mof_file) VALUES ('web', 'web', ?)`, []byte(mof)); err != nil {
		t.Fatalf("insert configuration: %v", err)
	}
	return db
}

func TestModuleDeleteHandler(t *testing.T) {
	// The audit of a deletion reads the database driver.
	prev := config.Current
	config.Current = &config.AppConfig{}
	t.Cleanup(func() { config.Current = prev })

	const token = "admin-test-token"
	for _, tc := range []struct {
		name  string
		mof   string
		inUse bool
	}{
		{"exact version", moduleInstance("cChoco", "2.6.0.0"), true},
		// PowerShell 7 can write ModuleVersion before ModuleName.
		{"version before name", "instance of cChocoSource as $r1\n{\n ModuleVersion = \"2.6.0.0\";\n ModuleName = \"cChoco\";\n};\n", true},
		{"name with another case", moduleInstance("CCHOCO", "2.6.0.0"), true},
		{"mof in utf-16", utf16LE(moduleInstance("cChoco", "2.6.0.0")), true},
		{"no version", moduleInstance("cChoco", ""), true},
		{"two versions, needed one first", moduleInstance("cChoco", "2.6.0.0") + moduleInstance("cChoco", "3.0.0"), true},
		{"two versions, needed one last", moduleInstance("cChoco", "1.0.0") + moduleInstance("cChoco", "2.6.0.0"), true},
		{"another version", moduleInstance("cChoco", "3.0.0"), false},
		{"another module", moduleInstance("Other", "2.6.0.0"), false},
		{"another module without a version", moduleInstance("Other", ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := moduleDeleteDB(t, token, tc.mof)
			req := httptest.NewRequest(http.MethodDelete, "/api/v1/modules/delete?id=7", nil)
			req.Header.Set("Authorization", "Token "+token)
			rec := httptest.NewRecorder()
			ModuleDeleteHandler(db)(rec, req)

			want, left := http.StatusOK, 0
			if tc.inUse {
				want, left = http.StatusConflict, 1
			}
			if rec.Code != want {
				t.Fatalf("code = %d, want %d (body=%q)", rec.Code, want, rec.Body.String())
			}
			if tc.inUse && !strings.Contains(rec.Body.String(), "configuration(s): web") {
				t.Errorf("the answer does not name the configuration: %q", rec.Body.String())
			}
			var n int
			if err := db.QueryRow(`SELECT COUNT(*) FROM modules WHERE id = 7`).Scan(&n); err != nil {
				t.Fatalf("count modules: %v", err)
			}
			if n != left {
				t.Fatalf("%d module left, want %d", n, left)
			}
		})
	}
}
