package api

import (
	"bytes"
	"database/sql"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

const (
	mofV1 = "instance of OMI_ConfigurationDocument { Version=\"1\"; };"
	mofV2 = "instance of OMI_ConfigurationDocument { Version=\"2\"; };"
)

// caller is a user with an API token.
type caller struct {
	id    int64
	token string
}

func seedCaller(t *testing.T, db *sql.DB, email, role string) caller {
	t.Helper()
	id, token := seedUser(t, db, email, role)
	return caller{id, token}
}

// putConfiguration sends a PUT as the caller. A nil mof sends no file.
func putConfiguration(t *testing.T, db *sql.DB, as caller, id int64, mof *string, fields map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if mof != nil {
		fw, err := mw.CreateFormFile("mof_file", "any.mof")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(*mof)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := apiTokenReq(http.MethodPut, "/api/v1/configuration_models/"+itob(id), as.token, as.id, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	w := httptest.NewRecorder()
	UpdateConfigurationModelHandler(db)(w, req)
	return w
}

func seedConfiguration(t *testing.T, db *sql.DB, name, mof string) int64 {
	t.Helper()
	if _, err := store.CreateConfigurationModel(db, &schema.ConfigurationModel{Name: name, OriginalName: &name, UploadedBy: "first@example.com", MofFile: []byte(mof)}); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = ?`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func mustGetConfiguration(t *testing.T, db *sql.DB, id int64) *schema.ConfigurationModel {
	t.Helper()
	cm, err := store.GetConfigurationModel(db, id)
	if err != nil {
		t.Fatal(err)
	}
	return cm
}

func TestUpdateConfiguration_KeepsVersionAuthorAndAudit(t *testing.T) {
	db := setupMigratedAPI(t)
	as := seedCaller(t, db, "admin@example.com", "admin")
	id := seedConfiguration(t, db, "web", mofV1)

	mof := mofV2
	if w := putConfiguration(t, db, as, id, &mof, map[string]string{"uploaded_by": "someone@example.com"}); w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}

	// The id is still the current version, and a missing name keeps the name.
	cur := mustGetConfiguration(t, db, id)
	if cur.Name != "web" || string(cur.MofFile) != mofV2 || cur.UploadedBy != "admin@example.com" {
		t.Errorf("current version: name %q, author %q, MOF %q", cur.Name, cur.UploadedBy, cur.MofFile)
	}
	if cur.PreviousID == nil {
		t.Fatal("the previous MOF was not kept")
	}
	old := mustGetConfiguration(t, db, *cur.PreviousID)
	if string(old.MofFile) != mofV1 || old.UploadedBy != "first@example.com" || old.OriginalName == nil || *old.OriginalName != "web" || old.Name == "web" {
		t.Errorf("old version: %+v", old)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM audit WHERE action = 'update' AND target = 'configuration_model' AND user_email = 'admin@example.com' AND before_value = ? AND after_value = ?`, itob(old.ID), itob(id)); n != 1 {
		t.Errorf("%d audit entries, want 1", n)
	}

	// The same MOF again is not a new version.
	if w := putConfiguration(t, db, as, id, &mof, nil); w.Code != http.StatusOK {
		t.Fatalf("same MOF: status %d", w.Code)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM configuration_model`); n != 2 {
		t.Errorf("%d versions after the same MOF, want 2", n)
	}

	// An old version cannot be modified.
	other := "instance of OMI_ConfigurationDocument { Version=\"3\"; };"
	if w := putConfiguration(t, db, as, old.ID, &other, nil); w.Code != http.StatusConflict {
		t.Errorf("old version: status %d, want 409", w.Code)
	}
	if got := mustGetConfiguration(t, db, old.ID); string(got.MofFile) != mofV1 {
		t.Error("the old version was modified")
	}

	// The old version can be restored.
	if err := store.RevertConfigurationModel(db, "sqlite", "web", id, old.ID); err != nil {
		t.Fatal(err)
	}
	if got := mustGetConfiguration(t, db, old.ID); got.Name != "web" {
		t.Errorf("restored version has the name %q", got.Name)
	}
}

func TestUpdateConfiguration_Refused(t *testing.T) {
	db := setupMigratedAPI(t)
	admin := seedCaller(t, db, "admin@example.com", "admin")
	user := seedCaller(t, db, "user@example.com", "user")
	id := seedConfiguration(t, db, "web", mofV1)
	seedConfiguration(t, db, "sql", mofV1)

	empty, text, valid := "", "hello", mofV2
	for _, tc := range []struct {
		name string
		as   caller
		id   int64
		mof  *string
		new  string
		want int
	}{
		{"no file", admin, id, nil, "", http.StatusBadRequest},
		{"empty file", admin, id, &empty, "", http.StatusBadRequest},
		{"not a MOF", admin, id, &text, "", http.StatusBadRequest},
		{"unknown id", admin, 9999, &valid, "", http.StatusNotFound},
		{"name of another configuration", admin, id, &valid, "SQL", http.StatusConflict},
		{"not an administrator", user, id, &valid, "", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := putConfiguration(t, db, tc.as, tc.id, tc.mof, map[string]string{"name": tc.new})
			if w.Code != tc.want {
				t.Errorf("status %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
			if cm := mustGetConfiguration(t, db, id); cm.Name != "web" || string(cm.MofFile) != mofV1 {
				t.Errorf("the configuration changed: %q %q", cm.Name, cm.MofFile)
			}
			if n := countRows(t, db, `SELECT COUNT(*) FROM configuration_model`); n != 2 {
				t.Errorf("%d rows, want 2", n)
			}
			if n := countRows(t, db, `SELECT COUNT(*) FROM audit WHERE target = 'configuration_model'`); n != 0 {
				t.Errorf("%d audit entries, want 0", n)
			}
		})
	}
}

// A renamed configuration keeps its history.
func TestUpdateConfiguration_Rename(t *testing.T) {
	db := setupMigratedAPI(t)
	as := seedCaller(t, db, "admin@example.com", "admin")
	id := seedConfiguration(t, db, "web", mofV1)
	mof := mofV2
	for _, name := range []string{"", "Front"} {
		if w := putConfiguration(t, db, as, id, &mof, map[string]string{"name": name}); w.Code != http.StatusOK {
			t.Fatalf("name %q: status %d: %s", name, w.Code, w.Body.String())
		}
	}
	if cm := mustGetConfiguration(t, db, id); cm.Name != "front" {
		t.Errorf("name %q, want front", cm.Name)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM configuration_model WHERE original_name = 'front'`); n != 2 {
		t.Errorf("%d versions under the new name, want 2", n)
	}
}

// The versions point to each other: each of them can still be deleted.
func TestUpdateConfiguration_VersionsCanBeDeleted(t *testing.T) {
	db := setupMigratedAPI(t)
	as := seedCaller(t, db, "admin@example.com", "admin")
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		t.Fatal(err)
	}
	for _, reverted := range []bool{false, true} {
		id := seedConfiguration(t, db, "web", mofV1)
		mof := mofV2
		if w := putConfiguration(t, db, as, id, &mof, nil); w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		old := *mustGetConfiguration(t, db, id).PreviousID
		if reverted {
			// Now each version is the previous one of the other.
			if err := store.RevertConfigurationModel(db, "sqlite", "web", id, old); err != nil {
				t.Fatal(err)
			}
		}
		for _, del := range []int64{old, id} {
			w := httptest.NewRecorder()
			DeleteConfigurationModelHandler(db)(w, apiTokenReq(http.MethodDelete, "/api/v1/configuration_models?id="+itob(del), as.token, as.id, nil))
			if w.Code != http.StatusOK {
				t.Errorf("reverted=%v: delete %d: status %d", reverted, del, w.Code)
			}
		}
		if n := countRows(t, db, `SELECT COUNT(*) FROM configuration_model`); n != 0 {
			t.Errorf("reverted=%v: %d rows left", reverted, n)
		}
	}
}

// Before 2.0.1, PUT changed the name and not original_name, and emptied the name when
// it was missing. These configurations can still be updated, and are repaired.
func TestUpdateConfiguration_RepairsOldUpdates(t *testing.T) {
	db := setupMigratedAPI(t)
	as := seedCaller(t, db, "admin@example.com", "admin")
	for _, tc := range []struct{ original, stored, want string }{
		{"web", "web-front", "web-front"},
		{"sql", "", "sql"},
	} {
		id := seedConfiguration(t, db, tc.original, mofV1)
		if _, err := db.Exec(`UPDATE configuration_model SET name = ? WHERE id = ?`, tc.stored, id); err != nil {
			t.Fatal(err)
		}
		mof := mofV2
		if w := putConfiguration(t, db, as, id, &mof, nil); w.Code != http.StatusOK {
			t.Fatalf("%q: status %d: %s", tc.stored, w.Code, w.Body.String())
		}
		cm := mustGetConfiguration(t, db, id)
		if cm.Name != tc.want || cm.OriginalName == nil || *cm.OriginalName != tc.want {
			t.Errorf("%q: %+v", tc.stored, cm)
		}
	}
}

// A new name alone does not put a failed node back in the queue.
func TestUpdateConfiguration_RenameKeepsNodeState(t *testing.T) {
	db := setupMigratedAPI(t)
	as := seedCaller(t, db, "admin@example.com", "admin")
	id := seedConfiguration(t, db, "web", mofV1)
	for _, q := range []string{
		`INSERT INTO agents (agent_id, node_name, state) VALUES ('a1', 'n1', 'error')`,
		`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('a1', 'front')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (s string) {
		if err := db.QueryRow(`SELECT state FROM agents WHERE agent_id = 'a1'`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	same, changed := mofV1, mofV2
	if w := putConfiguration(t, db, as, id, &same, map[string]string{"name": "front"}); w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if s := state(); s != "error" {
		t.Errorf("after the rename: state %q, want error", s)
	}
	if w := putConfiguration(t, db, as, id, &changed, nil); w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if s := state(); s != "pending_apply" {
		t.Errorf("after the new MOF: state %q, want pending_apply", s)
	}
}
