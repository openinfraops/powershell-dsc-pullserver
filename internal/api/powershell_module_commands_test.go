package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The commands of the PowerShell module that add and remove modules and configurations
// send what the API expects (#141).

const compiledMOF = `instance of OMI_ConfigurationDocument { Version="3"; };`

func TestPowerShellModuleAddsAndRemoves(t *testing.T) {
	for _, shell := range []string{"pwsh", "powershell"} {
		path, err := exec.LookPath(shell)
		if err != nil {
			t.Logf("%s is not installed", shell)
			continue
		}
		for _, c := range []struct {
			name, command string
			setup         func(t *testing.T, db *sql.DB)
			fails         []string // the error must contain them, nil = the command must succeed
			modules       string   // what is left
			configs       string
		}{
			{name: "add a module", command: `Add-DSCPullServerModule -Path new.zip`, modules: "Demo 1.2.3"},
			{name: "add a file that is not a module", command: `Add-DSCPullServerModule -Path web.mof`, fails: []string{"400"}},
			{name: "add a missing file", command: `Add-DSCPullServerModule -Path missing.zip`, fails: []string{"missing.zip"}},
			{name: "remove the only version of a module", command: `Remove-DSCPullServerModule -ModuleName demo`,
				setup: seedModules("Demo 1.0", "Other 1.0"), modules: "Other 1.0"},
			{name: "remove a module with several versions", command: `Remove-DSCPullServerModule -ModuleName Demo`,
				setup: seedModules("Demo 1.0", "Demo 2.0"), fails: []string{"1.0", "2.0", "-Version"}, modules: "Demo 1.0,Demo 2.0"},
			{name: "remove one version of a module", command: `Remove-DSCPullServerModule -ModuleName Demo -Version 1.0`,
				setup: seedModules("Demo 1.0", "Demo 2.0"), modules: "Demo 2.0"},
			{name: "remove an unknown version", command: `Remove-DSCPullServerModule -ModuleName Demo -Version 3.0`,
				setup: seedModules("Demo 1.0"), fails: []string{"Demo", "3.0", "not found"}, modules: "Demo 1.0"},
			{name: "remove an unknown module", command: `Remove-DSCPullServerModule -ModuleName Unknown`,
				setup: seedModules("Demo 1.0"), fails: []string{"Unknown", "not found"}, modules: "Demo 1.0"},
			{name: "remove a module of an empty server", command: `Remove-DSCPullServerModule -ModuleName Demo`,
				fails: []string{"Demo", "not found"}},

			{name: "add a configuration", command: `Add-DSCPullServerConfiguration -Path web.mof`, configs: "web"},
			{name: "add the same configuration", command: `$r = Add-DSCPullServerConfiguration -Path web.mof; if ($r.info -notmatch 'identical') { throw "got: $r" }`,
				setup: func(t *testing.T, db *sql.DB) { seedConfiguration(t, db, "web", compiledMOF) }, configs: "web"},
			// The old version is the first one of the list, and its name starts like the current one.
			{name: "remove a configuration", command: `Remove-DSCPullServerConfiguration -ConfigurationName WEB`,
				setup: func(t *testing.T, db *sql.DB) {
					seedConfiguration(t, db, "web", mofV1)
					old := seedConfiguration(t, db, "web-20260101_000000", mofV2)
					testutil.MustExec(t, db, `UPDATE configuration_model SET original_name = 'web' WHERE id = ?`, old)
				}, configs: "web-20260101_000000"},
			{name: "remove an unknown configuration", command: `Remove-DSCPullServerConfiguration -ConfigurationName unknown`,
				setup: func(t *testing.T, db *sql.DB) { seedConfiguration(t, db, "web", mofV1) },
				fails: []string{"unknown", "not found"}, configs: "web"},

			{name: "test a token", command: `if (-not (Test-DSCPullServerToken)) { throw 'refused' }`},
			{name: "test an expired token", command: `if (-not (Test-DSCPullServerToken)) { throw 'refused' }`,
				setup: func(t *testing.T, db *sql.DB) {
					testutil.MustExec(t, db, `UPDATE user_api_tokens SET expires_at = '2026-01-01 00:00:00'`)
				}, fails: []string{"401", "refused"}},
		} {
			t.Run(shell+"/"+c.name, func(t *testing.T) {
				db := testutil.SetupReregServerDB(t)
				token := testutil.SeedAPIToken(t, db, "admin")
				if c.setup != nil {
					c.setup(t, db)
				}
				out, err := runModuleCommand(t, path, moduleServer(t, db), token, c.command)
				if c.fails == nil && err != nil {
					t.Errorf("%v: %s", err, out)
				}
				if c.fails != nil && err == nil {
					t.Errorf("no error, got %s", out)
				}
				for _, want := range c.fails {
					if !strings.Contains(out, want) {
						t.Errorf("the error does not contain %q: %s", want, out)
					}
				}
				if got := namesLeft(t, db, `SELECT name || ' ' || version FROM modules ORDER BY 1`); got != c.modules {
					t.Errorf("modules left: %q, want %q", got, c.modules)
				}
				if got := namesLeft(t, db, `SELECT name FROM configuration_model ORDER BY 1`); got != c.configs {
					t.Errorf("configurations left: %q, want %q", got, c.configs)
				}
			})
		}
	}
}

// moduleServer serves the routes that the commands use, as internal/routes does, for the
// administrator of the test.
func moduleServer(t *testing.T, db *sql.DB) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/modules", ModuleListHandler(db))
	// Behind the real check of the token, for Test-DSCPullServerToken.
	mux.Handle("GET /api/v1/about", auth.JwtOrAPITokenAuthMiddleware(db)(AboutAPIHandler(db)))
	mux.HandleFunc("POST /api/v1/modules/upload", ModuleUploadHandler(db))
	mux.HandleFunc("DELETE /api/v1/modules/delete", ModuleDeleteHandler(db))
	mux.HandleFunc("GET /api/v1/configuration_models", ListConfigurationModelsHandler(db))
	mux.HandleFunc("POST /api/v1/configuration_models", CreateConfigurationModelHandler(db))
	mux.HandleFunc("DELETE /api/v1/configuration_models", DeleteConfigurationModelHandler(db))
	var userID int64
	if err := db.QueryRow(`SELECT id FROM users WHERE role = 'admin'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	// The sign-in middleware of the server gives the user to the handlers.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "userId", userID)))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// runModuleCommand runs a command of the module from a folder that has a module (new.zip)
// and a configuration (web.mof). The paths of the command are relative: Set-Location does
// not change the current folder of the .NET methods.
func runModuleCommand(t *testing.T, shell, url, token, command string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"new.zip": makeModuleZip(t, map[string]string{"Demo.psd1": psd1("1.2.3")}),
		"web.mof": []byte(compiledMOF),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// One line for the error: the console cuts the long ones.
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
Import-Module ../../powershell/DSCPullServer/DSCPullServer.psd1
Connect-DSCPullServer -ServerUrl '%s' -Token '%s'
Set-Location -LiteralPath '%s'
try { %s } catch { [Console]::Out.WriteLine("$($_.Exception.Message) $($_.ErrorDetails.Message)"); exit 1 }`, url, token, dir, command)
	out, err := exec.Command(shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script).CombinedOutput()
	return string(out), err
}

// seedModules stores modules given as "name version".
func seedModules(modules ...string) func(*testing.T, *sql.DB) {
	return func(t *testing.T, db *sql.DB) {
		t.Helper()
		for _, module := range modules {
			name, version, _ := strings.Cut(module, " ")
			testutil.MustExec(t, db, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, 'x', 'x')`, name, version)
		}
	}
}

func namesLeft(t *testing.T, db *sql.DB, query string) string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(names, ",")
}
