package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

func listConfigurations(db *sql.DB, query string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	ListConfigurationModelsHandler(db)(w, httptest.NewRequest(http.MethodGet, "/api/v1/configuration_models"+query, nil))
	return w
}

func setupConfigurationList(t *testing.T) *sql.DB {
	t.Helper()
	db := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, db, false)
	seedConfiguration(t, db, "dc01", mofV1)
	seedConfiguration(t, db, "web<01>", mofV2)
	return db
}

func TestListConfigurations(t *testing.T) {
	db := setupConfigurationList(t)

	// With content=1, the answer is what encoding the whole list gives.
	list, err := store.ListConfigurationVersions(db, store.ConfigurationListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range list {
		if err := store.ReadConfigurationContent(db, &list[i]); err != nil {
			t.Fatal(err)
		}
	}
	var want strings.Builder
	if err := json.NewEncoder(&want).Encode(list); err != nil {
		t.Fatal(err)
	}
	w := listConfigurations(db, "?content=1&limit=50")
	if w.Code != http.StatusOK || w.Body.String() != want.String() || w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("%d %q:\n got %s\nwant %s", w.Code, w.Header().Get("Content-Type"), w.Body, want.String())
	}

	for query, names := range map[string][]string{
		"?content=0":                           {"web<01>", "dc01"},
		"?content=0&current=1":                 {"dc01", "web<01>"},
		"?content=0&limit=1&offset=1":          {"dc01"},
		"":                                     {"web<01>", "dc01"},
		"?content=x":                           {"web<01>", "dc01"},
		"?current=1":                           {"dc01", "web<01>"},
		"?limit=1":                             {"web<01>"},
		"?content=1&limit=50&offset=2":         {},
		"?content=0&offset=2":                  {},
		"?content=1&current=1&limit=1":         {"dc01"},
		"?content=0&current=1&limit=5&offset=": {"dc01", "web<01>"},
	} {
		w := listConfigurations(db, query)
		var rows []map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || rows == nil {
			t.Fatalf("%s: %v in %s", query, err, w.Body)
		}
		if len(rows) != len(names) {
			t.Fatalf("%s: %d rows, want %d", query, len(rows), len(names))
		}
		for i, row := range rows {
			_, hasMof := row["mof_file"]
			if row["name"] != names[i] || hasMof != strings.Contains(query, "content=1") || row["mof_sha256"] == nil {
				t.Errorf("%s, row %d: %v", query, i, row)
			}
		}
	}

	for _, query := range []string{"?content=1", "?content=1&current=1", "?content=1&limit=51", "?limit=0", "?limit=-1", "?limit=x", "?offset=-1", "?offset=x"} {
		if w := listConfigurations(db, query); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", query, w.Code)
		}
	}
}

// Without content=1, no MOF is read: here, reading one is an error.
func TestListConfigurationsWithoutContentReadsNoMOF(t *testing.T) {
	db := setupConfigurationList(t)
	testutil.MustExec(t, db, `ALTER TABLE configuration_model RENAME COLUMN mof_file TO gone`)
	if w := listConfigurations(db, ""); w.Code != http.StatusOK {
		t.Errorf("without content: %d %s", w.Code, w.Body)
	}
	if w := listConfigurations(db, "?content=1&limit=50"); w.Code != http.StatusInternalServerError {
		t.Errorf("first MOF not readable: %d, want 500", w.Code)
	}
}

// brokenAfterFirst closes the database once the first MOF is sent.
type brokenAfterFirst struct {
	*httptest.ResponseRecorder
	db *sql.DB
}

func (b brokenAfterFirst) Write(p []byte) (int, error) {
	b.db.Close()
	return b.ResponseRecorder.Write(p)
}

// An error in the middle cuts the answer: the client must not take it for a full list.
func TestListConfigurationsCutsAnAnswerThatFails(t *testing.T) {
	db := setupConfigurationList(t)
	defer func() {
		if p := recover(); p != http.ErrAbortHandler {
			t.Errorf("recovered %v, want http.ErrAbortHandler", p)
		}
	}()
	ListConfigurationModelsHandler(db)(brokenAfterFirst{httptest.NewRecorder(), db}, httptest.NewRequest(http.MethodGet, "/api/v1/configuration_models?content=1&limit=50", nil))
	t.Error("the answer looks complete")
}

// deleteAfterFirst deletes the other versions once the first MOF is sent.
type deleteAfterFirst struct {
	*httptest.ResponseRecorder
	db *sql.DB
}

func (d deleteAfterFirst) Write(p []byte) (int, error) {
	if _, err := d.db.Exec(`DELETE FROM configuration_model WHERE name = 'dc01'`); err != nil {
		return 0, err
	}
	return d.ResponseRecorder.Write(p)
}

// A version deleted while the answer is sent is left out, and the answer stays complete.
func TestListConfigurationsSkipsADeletedVersion(t *testing.T) {
	db := setupConfigurationList(t)
	w := deleteAfterFirst{httptest.NewRecorder(), db}
	ListConfigurationModelsHandler(db)(w, httptest.NewRequest(http.MethodGet, "/api/v1/configuration_models?content=1&limit=50", nil))
	var rows []map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 1 || rows[0]["name"] != "web<01>" {
		t.Errorf("%v in %s", err, w.Body)
	}
}
