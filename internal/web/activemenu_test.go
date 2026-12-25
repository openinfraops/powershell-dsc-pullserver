package web

import "testing"

// TestActiveMenuForPath locks the path -> sidebar menu mapping that drives the
// active highlight. Since this function is the single source of truth (see
// templates/menu.tmpl), a regression here means a page highlights the wrong
// menu item (or none) on first paint.
func TestActiveMenuForPath(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"/web", "dashboard"},
		{"/web/", "dashboard"},
		{"/web/nodes", "nodes"},
		{"/web/node/11111111-1111-1111-1111-111111111111", "nodes"},
		{"/web/node/11111111-1111-1111-1111-111111111111/properties", "nodes"},
		{"/web/modules", "modules"},
		{"/web/configuration_model", "configuration_model"},
		{"/web/configuration_model/MyConfig", "configuration_model"},
		{"/web/errors", "errors"},
		{"/web/scheduler", "scheduler"},
		{"/web/users", "users"},
		{"/web/user_edit", "users"},
		{"/web/user_password", "users"},
		{"/web/saml_config", "saml_config"},
		{"/web/admin/audit", "audit"},
		{"/web/admin/notifications", "notifications"},
		{"/web/admin/dsc_settings", "dsc_settings"},
		{"/web/rings/groups", "rings"},
		{"/web/rings/groups/5", "rings"},
		{"/web/rings/rollout", "rings"},
		{"/web/rings/rollout/7", "rings"},
		// Pages that are not part of the sidebar must not highlight anything.
		{"/web/login", ""},
		{"/web/profile", ""},
		{"/templates/properties.tmpl", ""},
		{"/web/does-not-exist", ""},
		{"/", ""},
		{"/api/v1/agents", ""},
	}
	for _, c := range cases {
		if got := ActiveMenuForPath(c.path); got != c.want {
			t.Errorf("ActiveMenuForPath(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}
