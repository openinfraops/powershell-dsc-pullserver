package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	_ "modernc.org/sqlite"
)

func TestGetModuleVersionHandler(t *testing.T) {
	db, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec("CREATE TABLE modules (name TEXT, version TEXT)"); err != nil {
		t.Fatal(err)
	}

	for name, versions := range map[string][]string{
		"ascending":  {"9.1.0", "10.0.0"},
		"descending": {"10.0.0", "9.1.0"},
		"mixed":      {"invalid", "1.0.0.9", "1.0.0.10", "zzz"},
		"invalid":    {"dev"},
	} {
		for _, v := range versions {
			if _, err := db.Exec("INSERT INTO modules (name, version) VALUES (?, ?)", name, v); err != nil {
				t.Fatal(err)
			}
		}
	}

	handler := GetModuleVersionHandler(db)
	for _, tc := range []struct{ path, want string }{
		{"ascending?latest=1", "10.0.0"},
		{"ascending", "10.0.0"},
		{"descending?latest=1", "10.0.0"},
		{"descending", "10.0.0"},
		{"ascending?version=9.1.0", "9.1.0"},
		{"ascending?version=9.1.0&latest=1", "10.0.0"},
		{"ascending?version=8.0.0", ""},
		{"mixed", "1.0.0.10"},
		{"invalid?latest=1", ""},
		{"invalid?version=dev", "dev"},
		{"missing", ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/modules/"+tc.path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			var got struct {
				Available bool
				Version   string
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Available != (tc.want != "") || got.Version != tc.want {
				t.Errorf("got %+v, want available=%v version=%q", got, tc.want != "", tc.want)
			}
		})
	}
}
