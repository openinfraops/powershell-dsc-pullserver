package web

import "strings"

// ActiveMenuForPath returns the sidebar menu key that should be highlighted for
// a request path. It is the single source of truth for the sidebar active state
// (see templates/menu.tmpl, which turns this key into the "active" class and,
// for the Administration children, into "menu-open" on the parent).
//
// Centralising the mapping here means adding a route only requires updating this
// function instead of a per-handler literal, and detail pages (e.g. a node or a
// configuration model) highlight their parent menu automatically through the
// prefix matches.
//
// It returns "" for pages that are not part of the sidebar (login, the profile
// page, the 404 and access-denied pages, the properties editor), which then
// render no highlighted item as expected.
func ActiveMenuForPath(p string) string {
	switch {
	case p == "/web" || p == "/web/":
		return "dashboard"
	case p == "/web/nodes" || strings.HasPrefix(p, "/web/node/"):
		return "nodes"
	case p == "/web/modules":
		return "modules"
	case p == "/web/configuration_model" || strings.HasPrefix(p, "/web/configuration_model/"):
		return "configuration_model"
	case p == "/web/errors":
		return "errors"
	case p == "/web/scheduler":
		return "scheduler"
	case p == "/web/users" || p == "/web/user_edit" || p == "/web/user_password":
		return "users"
	case p == "/web/saml_config":
		return "saml_config"
	case p == "/web/admin/audit":
		return "audit"
	case p == "/web/admin/notifications":
		return "notifications"
	case p == "/web/admin/dsc_settings":
		return "dsc_settings"
	// "Deployment rings" is a single sidebar entry with two tabs (Groups
	// management and Rollout). Both tabs (and the ring detail page) belong to
	// the same menu key, so the item stays highlighted whichever tab is shown.
	case p == "/web/rings/groups" || strings.HasPrefix(p, "/web/rings/groups/"):
		return "rings"
	case p == "/web/rings/rollout" || strings.HasPrefix(p, "/web/rings/rollout/"):
		return "rings"
	}
	return ""
}
