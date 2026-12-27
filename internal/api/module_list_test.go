package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	_ "modernc.org/sqlite"
)

func TestGetModuleVersionHandler_LatestNumericSort(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE modules (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, version TEXT)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	for _, v := range []string{"1.9.0", "9.1.0", "10.0.0", "10.2.0", "10.10.0"} {
		if _, err := db.Exec(`INSERT INTO modules (name, version) VALUES (?, ?)`, "TestMod", v); err != nil {
			t.Fatalf("insert %s: %v", v, err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/modules/TestMod?latest=1", nil)
	rec := httptest.NewRecorder()
	GetModuleVersionHandler(db)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var got struct {
		Available bool   `json:"available"`
		Version   string `json:"version"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.Available || got.Version != "10.10.0" {
		t.Fatalf("got %+v, want available=true version=10.10.0", got)
	}
}
