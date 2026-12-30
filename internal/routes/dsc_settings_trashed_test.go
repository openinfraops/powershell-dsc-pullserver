package routes

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A client that does not know reenroll_trashed_nodes keeps it as it is (#138).
func TestReenrollTrashedNodesSetting(t *testing.T) {
	l := newSessionLab(t)
	token := []string{"Authorization", "Token " + l.tk.adminAPIToken}
	for _, step := range []struct{ sent, want string }{
		{``, "false"},
		{`,"reenroll_trashed_nodes":true`, "true"},
		{``, "true"},
		{`,"reenroll_trashed_nodes":false`, "false"},
	} {
		if w := l.do("PUT", "/api/v1/dsc/settings", fmt.Sprintf(settingsBody, false, step.sent), nil, token...); w.Code != http.StatusOK {
			t.Fatalf("PUT %q: %d %s", step.sent, w.Code, w.Body)
		}
		if w := l.do("GET", "/api/v1/dsc/settings", "", nil, token...); !strings.Contains(w.Body.String(), `"reenroll_trashed_nodes":`+step.want) {
			t.Errorf("after %q: %s, want %s", step.sent, w.Body, step.want)
		}
	}
	var audited int
	if err := l.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'settings.update' AND details LIKE 'reenroll_trashed_nodes set to %'`).Scan(&audited); err != nil || audited != 2 {
		t.Errorf("%d changes audited, want 2 (%v)", audited, err)
	}
}
