package api

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// An upload replaces the current version at once: a failure, or uploads at the same moment,
// leave exactly one current version.

func TestConfigurationUpload(t *testing.T) {
	checkConfigurationUpload(t, testutil.SetupReregServerDB(t),
		`CREATE TRIGGER refuse_new BEFORE INSERT ON configuration_model BEGIN SELECT RAISE(ABORT, 'stop'); END`)
}

func TestMSSQL_ConfigurationUpload(t *testing.T) {
	checkConfigurationUpload(t, testutil.SetupMSSQLReregServerDB(t),
		`CREATE TRIGGER refuse_new ON configuration_model AFTER INSERT AS THROW 51000, 'stop', 1`)
}

type uploadLab struct {
	t    *testing.T
	db   *sql.DB
	user int64
}

// send uploads web.mof with an API token, as a script does.
func (l *uploadLab) send(user int64, content string) int {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	file, err := form.CreateFormFile("mof_file", "Web.mof")
	if err != nil {
		l.t.Error(err)
		return 0
	}
	fmt.Fprintf(file, "instance of OMI_ConfigurationDocument { %s }", content)
	form.Close()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/configuration_models", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	r.Header.Set("Authorization", "Token upload-token")
	w := httptest.NewRecorder()
	CreateConfigurationModelHandler(l.db)(w, r.WithContext(context.WithValue(r.Context(), "userId", user)))
	return w.Code
}

// current returns the content of the only current version.
func (l *uploadLab) current(when string) string {
	l.t.Helper()
	if n := countRows(l.t, l.db, `SELECT COUNT(*) FROM configuration_model WHERE name = 'web'`); n != 1 {
		l.t.Errorf("%s: %d current versions, want 1", when, n)
		return ""
	}
	var mof []byte
	if err := l.db.QueryRow(`SELECT mof_file FROM configuration_model WHERE name = 'web'`).Scan(&mof); err != nil {
		l.t.Fatal(err)
	}
	return string(mof)
}

func checkConfigurationUpload(t *testing.T, db *sql.DB, refuse string) {
	l := &uploadLab{t: t, db: db, user: seedUploadUser(t, db)}
	if code := l.send(l.user, "v1"); code != 201 {
		t.Fatalf("first version: %d", code)
	}
	if code := l.send(l.user, "v1"); code != 200 {
		t.Errorf("same content: %d, want 200", code)
	}
	if code := l.send(l.user, "v2"); code != 201 || !strings.Contains(l.current("second version"), "v2") {
		t.Errorf("second version: %d", code)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM configuration_model c INNER JOIN configuration_model p ON p.id = c.previous_id WHERE c.name = 'web' AND p.name LIKE 'web-%' AND p.original_name = 'web'`); n != 1 {
		t.Errorf("the new version is not linked to the old one")
	}

	testutil.MustExec(t, db, refuse)
	if code := l.send(l.user, "v3"); code != 500 || !strings.Contains(l.current("new version refused"), "v2") {
		t.Errorf("new version refused: %d", code)
	}
	testutil.MustExec(t, db, `DROP TRIGGER refuse_new`)

	// The author cannot be read.
	if code := l.send(l.user+1000, "v4"); code != 500 || !strings.Contains(l.current("unknown author"), "v2") {
		t.Errorf("unknown author: %d", code)
	}

	// Two current versions, left by an older server: the next upload leaves one.
	testutil.MustExec(t, db, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file) SELECT name, original_name, uploaded_by, mof_file FROM configuration_model WHERE name = 'web'`)
	if code := l.send(l.user, "v5"); code != 201 || !strings.Contains(l.current("after two current versions"), "v5") {
		t.Errorf("after two current versions: %d", code)
	}

	before := countRows(t, db, `SELECT COUNT(*) FROM configuration_model`)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if code := l.send(l.user, fmt.Sprintf("same moment %d", i)); code != 201 {
				t.Errorf("upload %d: %d", i, code)
			}
		})
	}
	wg.Wait()
	l.current("uploads at the same moment")
	if n := countRows(t, db, `SELECT COUNT(*) FROM configuration_model`); n != before+12 {
		t.Errorf("%d versions, want %d", n, before+12)
	}
}

func seedUploadUser(t *testing.T, db *sql.DB) (id int64) {
	t.Helper()
	testutil.MustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role, source, is_active) VALUES ('U', 'P', 'up@load.local', 'x', 'admin', 'local', 1)`)
	if err := db.QueryRow(`SELECT id FROM users WHERE email = 'up@load.local'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := store.StoreAPIToken(db, id, "upload-token", "upload", store.APITokenEnd(1)); err != nil {
		t.Fatal(err)
	}
	return id
}
