package routes

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

const settingsBody = `{"certificate_renewal_days":30,"reregistration_mode":"deny","ephemeral_reregistration_mode":"approval","registration_validation_mode":"strict","group_deployment_enabled":%t%s}`

// dump gives the content of the tables that the protected routes change.
func (l *sessionLab) dump() string {
	l.t.Helper()
	var out strings.Builder
	for _, q := range []string{
		`SELECT group_id || state || COALESCE(forced_by, '') FROM group_gate ORDER BY group_id`,
		`SELECT group_id || promotion_mode || promotion_percent FROM group_rollout_policy ORDER BY group_id`,
		`SELECT group_id || '>' || depends_on_group_id FROM group_dependencies ORDER BY 1`,
		`SELECT email || role || is_active || password_hash FROM users ORDER BY id`,
		`SELECT group_deployment_enabled || group_deployment_paused || rollout_console_only FROM dsc_settings`,
	} {
		rows, err := l.db.Query(q)
		if err != nil {
			l.t.Fatalf("%s: %v", q, err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				l.t.Fatal(err)
			}
			out.WriteString(s + "\n")
		}
		rows.Close()
	}
	return out.String()
}

func TestReleaseFromTheConsoleOnly(t *testing.T) {
	l := newSessionLab(t)
	cookie := l.login("admin@matrix.local")
	token := []string{"Authorization", "Token " + l.tk.adminAPIToken}
	bearer := []string{"Authorization", "Bearer " + cookie.Value}
	testutil.MustExec(t, l.db, `INSERT INTO deployment_groups (id, name, position) VALUES (901, 'c-rec', 901), (902, 'c-prod', 902)`)
	testutil.MustExec(t, l.db, `INSERT INTO group_dependencies (group_id, depends_on_group_id) VALUES (902, 901)`)
	testutil.MustExec(t, l.db, `UPDATE dsc_settings SET group_deployment_enabled = 1, group_deployment_paused = 1`)
	settings := func(enabled bool, more string) string { return fmt.Sprintf(settingsBody, enabled, more) }
	user := fmt.Sprintf("/api/v1/users/%d", l.userID("user@matrix.local"))

	protected := []struct{ method, path, body string }{
		{"POST", "/api/v1/rollout/gates/902/force", `{"reason":"x"}`},
		{"POST", "/api/v1/rollout/gates/902/approve", `{"reason":"x"}`},
		{"POST", "/api/v1/rollout/gates/902/unfreeze", `{"reason":"x"}`},
		{"PUT", "/api/v1/rollout/pause", `{"paused":false}`},
		{"PUT", "/api/v1/rollout/groups/902/policy", `{"gate_enabled":false}`},
		{"DELETE", "/api/v1/rollout/groups/902/dependencies/901", ``},
		{"PUT", "/api/v1/dsc/settings", settings(false, "")},
		{"PUT", "/api/v1/dsc/settings", settings(true, `,"group_deployment_paused":false`)},
		{"PUT", "/api/v1/dsc/settings", settings(true, `,"rollout_console_only":false`)},
		{"POST", "/api/v1/users", `{"email":"new@matrix.local","password":"Password-1234","role":"admin"}`},
		{"PUT", user, `{"role":"admin"}`},
		{"POST", user + "/password", `{"new_password":"Password-1234"}`},
		{"POST", user + "/active?active=false", ``},
		{"PUT", "/api/v1/saml/config", `{}`},
		{"POST", "/api/v1/saml/upload_sp_keycert", ``},
	}

	// Off by default: a token is not refused by the setting.
	const refused = "from the console only"
	if w := l.do("POST", "/api/v1/rollout/gates/902/unfreeze", `{"reason":"x"}`, nil, token...); w.Code != http.StatusOK {
		t.Fatalf("setting off, unfreeze with a token: %d %s", w.Code, w.Body)
	}

	// A token can turn the setting on.
	if w := l.do("PUT", "/api/v1/dsc/settings", settings(true, `,"rollout_console_only":true`), nil, token...); w.Code != http.StatusOK {
		t.Fatalf("turn the setting on: %d %s", w.Code, w.Body)
	}
	before := l.dump()
	for _, r := range protected {
		for name, header := range map[string][]string{"token": token, "bearer": bearer} {
			if w := l.do(r.method, r.path, r.body, nil, header...); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), refused) {
				t.Errorf("%s %s with a %s: %d %s, want 403", r.method, r.path, name, w.Code, w.Body)
			}
		}
	}
	if after := l.dump(); after != before {
		t.Errorf("a refused request changed the database:\n%s\nwas\n%s", after, before)
	}
	var audits, named int
	if err := l.db.QueryRow(`SELECT COUNT(*), SUM(CASE WHEN user_email = 'admin@matrix.local' THEN 1 ELSE 0 END) FROM audit WHERE action = 'rollout.console_only.refused'`).Scan(&audits, &named); err != nil {
		t.Fatal(err)
	}
	if want := 2 * len(protected); audits != want || named != want {
		t.Errorf("%d refusals in the audit, %d with the account, want %d", audits, named, want)
	}

	// What stops a deployment, and what does not concern the rings, stays open to a token.
	for _, r := range []struct{ method, path, body string }{
		{"POST", "/api/v1/rollout/gates/902/freeze", `{"reason":"alert"}`},
		{"PUT", "/api/v1/rollout/pause", `{"paused":true}`},
		{"POST", "/api/v1/rollout/groups/901/dependencies", `{"depends_on":999999}`},
		{"POST", "/api/v1/rollout/gates/902/unapprove", `{"reason":"x"}`},
		{"PUT", "/api/v1/dsc/settings", settings(true, "")},
		{"GET", "/api/v1/rollout", ``},
		{"GET", "/api/v1/users", ``},
		{"GET", "/api/v1/saml/config", ``},
	} {
		if w := l.do(r.method, r.path, r.body, nil, token...); w.Code == http.StatusForbidden {
			t.Errorf("%s %s with a token: %d %s", r.method, r.path, w.Code, w.Body)
		}
	}
	// A setting that cannot be read does not open the routes.
	testutil.MustExec(t, l.db, `UPDATE dsc_settings SET rollout_console_only = 'broken'`)
	if w := l.do("POST", "/api/v1/rollout/gates/902/force", `{"reason":"x"}`, nil, token...); w.Code != http.StatusInternalServerError {
		t.Errorf("setting not readable: %d, want 500", w.Code)
	}
	testutil.MustExec(t, l.db, `UPDATE dsc_settings SET rollout_console_only = 1`)

	// The console is never refused by the setting. The last one turns it off.
	for _, r := range protected {
		if w := l.do(r.method, r.path, r.body, cookie); strings.Contains(w.Body.String(), refused) || w.Code == http.StatusUnauthorized {
			t.Errorf("%s %s from the console: %d %s", r.method, r.path, w.Code, w.Body)
		}
	}
	if w := l.do("POST", "/api/v1/rollout/gates/902/unfreeze", `{"reason":"x"}`, nil, token...); w.Code != http.StatusOK {
		t.Errorf("setting turned off, unfreeze with a token: %d %s", w.Code, w.Body)
	}
}
