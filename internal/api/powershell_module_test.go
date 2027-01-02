package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

const readAllConfigurations = `$ErrorActionPreference = 'Stop'
Import-Module ../../powershell/DSCPullServer/DSCPullServer.psm1
& (Get-Module DSCPullServer) { $script:DSCPullServerSession = @{ ServerUrl = '%s'; AuthType = 'Token'; Token = 'x' } }
$all = @(Get-DSCPullServerConfiguration -IncludeContent)
"versions=$($all.Count) names=$(@($all | ForEach-Object { $_.name } | Sort-Object -Unique).Count) mofs=$(@($all | Where-Object { $_.mof_file }).Count)"`

// Get-DSCPullServerConfiguration -IncludeContent gives every version of the list, also when
// others are published or deleted while it reads, and fails when one cannot be read.
func TestPowerShellModuleReadsEveryConfiguration(t *testing.T) {
	const count = 60
	for _, shell := range []string{"pwsh", "powershell"} {
		path, err := exec.LookPath(shell)
		if err != nil {
			t.Logf("%s is not installed", shell)
			continue
		}
		for name, c := range map[string]struct {
			versions int
			during   func(db *sql.DB, read int)
			want     string // "" = the command must fail
		}{
			"empty":  {0, nil, "versions=0 names=0 mofs=0"},
			"single": {1, nil, "versions=1 names=1 mofs=1"},
			"publication": {count, func(db *sql.DB, read int) {
				seedConfiguration(t, db, fmt.Sprintf("new%03d", read), mofV2)
			}, "versions=60 names=60 mofs=60"},
			"deletion": {count, func(db *sql.DB, read int) {
				if read == 1 {
					testutil.MustExec(t, db, `DELETE FROM configuration_model WHERE name = 'c000'`)
				}
			}, "versions=59 names=59 mofs=59"},
			"read error": {count, func(db *sql.DB, read int) {
				if read == 5 {
					testutil.MustExec(t, db, `ALTER TABLE configuration_model RENAME COLUMN mof_file TO gone`)
				}
			}, ""},
		} {
			t.Run(shell+"/"+name, func(t *testing.T) {
				db := testutil.SetupMigratedDB(t)
				testutil.InjectShared(t, db, false)
				for i := 0; i < c.versions; i++ {
					seedConfiguration(t, db, fmt.Sprintf("c%03d", i), mofV1)
				}
				read := 0
				mux := http.NewServeMux()
				mux.HandleFunc("GET /api/v1/configuration_models", ListConfigurationModelsHandler(db))
				mux.HandleFunc("GET /api/v1/configuration_models/{id}", func(w http.ResponseWriter, r *http.Request) {
					GetConfigurationModelHandler(db)(w, r)
					if read++; c.during != nil {
						c.during(db, read)
					}
				})
				server := httptest.NewServer(mux)
				defer server.Close()
				out, err := exec.Command(path, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", fmt.Sprintf(readAllConfigurations, server.URL)).CombinedOutput()
				if c.want == "" {
					if err == nil {
						t.Errorf("no error, got %s", out)
					}
					return
				}
				if err != nil || strings.TrimSpace(string(out)) != c.want {
					t.Errorf("got %s (%v), want %s", out, err, c.want)
				}
			})
		}
	}
}

// Only a version that does not exist gives 404: a script skips it as deleted.
func TestGetConfigurationReadError(t *testing.T) {
	db := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, db, false)
	seedConfiguration(t, db, "dc01", mofV1)
	list, err := store.ListConfigurationVersions(db, store.ConfigurationListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	get := func(id int64) int {
		w := httptest.NewRecorder()
		GetConfigurationModelHandler(db)(w, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/configuration_models/%d", id), nil))
		return w.Code
	}
	if a, b := get(list[0].ID), get(999999); a != http.StatusOK || b != http.StatusNotFound {
		t.Errorf("existing: %d, unknown: %d", a, b)
	}
	testutil.MustExec(t, db, `ALTER TABLE configuration_model RENAME COLUMN mof_file TO gone`)
	if code := get(list[0].ID); code != http.StatusInternalServerError {
		t.Errorf("read error: %d, want 500", code)
	}
}
