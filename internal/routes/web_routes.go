package routes

import (
	"database/sql"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/api"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/middleware"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/staticassets"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/web"
)

// init registers the MIME types for the webfont file extensions that Go does
// not know by default. The web console vendors Font Awesome locally under
// /web/vendor/, and the CSS loads the .woff/.woff2/.ttf/.eot files through
// url(). Without a registered type, http.FileServer would serve them as
// application/octet-stream, which some browsers refuse to load as a font.
func init() {
	fontTypes := map[string]string{
		".woff":  "font/woff",
		".woff2": "font/woff2",
		".ttf":   "font/ttf",
		".otf":   "font/otf",
		".eot":   "application/vnd.ms-fontobject",
	}
	for ext, typ := range fontTypes {
		mime.AddExtensionType(ext, typ)
	}
}

// cacheControlForAsset returns the Cache-Control header for a static asset
// served under /web/, given the cleaned relative path (e.g. "vendor/adminlte/
// adminlte.min.css" or "style.css") and whether the request carried a
// cache-busting version.
//
//   - Versioned assets (a template rendered them through {{asset}}, so the URL
//     changes whenever the content changes) are immutable: the browser caches
//     them forever and a new release simply references new URLs, so there is no
//     re-validation on every page navigation and no risk of serving a stale file.
//   - Vendored third-party libraries are pinned by version and rarely change, so
//     they get a long max-age instead of re-validating on every navigation.
//   - The app's own assets are re-validated on each load so a new release never
//     serves stale JS/CSS when they are requested without a cache-buster.
func cacheControlForAsset(relativePath string, versioned bool) string {
	if versioned {
		return "public, max-age=31536000, immutable"
	}
	if strings.HasPrefix(relativePath, "vendor/") {
		return "public, max-age=2592000, must-revalidate"
	}
	return "no-cache, must-revalidate"
}

// webRouteCtx carries the shared dependencies of RegisterWebRoutes so the route
// registration can be decomposed into per-domain groups (F23: pure extraction,
// no logic change). The per-domain stores are built once and injected here so
// handlers hold no sql.DB handle (OPT6/F24).
type webRouteCtx struct {
	mux               *http.ServeMux
	dbConn            *sql.DB
	jwtAuthMiddleware func(http.Handler) http.Handler
	webFS             fs.FS
	adminOnly         func(http.Handler) http.Handler
	consoleOnly       func(http.Handler) http.Handler // see api.ConsoleReleaseOnly
	renderDenied      func(http.ResponseWriter, *http.Request)
	nodeStore         *store.NodeStore
	tagStore          *store.TagStore
	groupStore        *store.GroupStore
	rolloutStore      *store.RolloutStore
	auditStore        *store.AuditStore
	webStatic         http.Handler
}

// registerCoreRoutes registers the root redirect, the health/metrics/about/my
// endpoints and the profile page.
func (c *webRouteCtx) registerCoreRoutes() {
	mux := c.mux
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			http.Redirect(w, r, "/web", http.StatusFound)
			return
		}
		web.NotFoundHandler(w, r)
	})
	// Monitoring endpoints. /health is unauthenticated (for load balancers and
	// health checks); /metrics is gated by web_ui.metrics_token or a valid user
	// API token (the same {TOKEN_API} used by /api/v1/*).
	mux.Handle("GET /health", api.HealthHandler(c.dbConn))
	mux.Handle("GET /metrics", api.MetricsHandler(c.dbConn))
	mux.Handle("GET /api/v1/about", c.jwtAuthMiddleware(http.HandlerFunc(api.AboutAPIHandler(c.dbConn))))
	mux.Handle("GET /api/v1/my", c.jwtAuthMiddleware(http.HandlerFunc(api.MyUserInfoHandler(c.dbConn))))
	mux.Handle("POST /api/v1/my/password", c.jwtAuthMiddleware(c.consoleOnly(api.ChangeOwnPasswordHandler(c.dbConn))))
	mux.Handle("GET /web/password", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(WebPasswordHandler)))
	mux.Handle("/web/profile", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.ProfileHandler)))
}

// registerTokenAndSAMLRoutes registers the user API token endpoints and the
// SAML status/userinfo/config endpoints.
func (c *webRouteCtx) registerTokenAndSAMLRoutes() {
	mux := c.mux
	// User API tokens
	mux.Handle("GET /api/v1/users/{id}/tokens", c.jwtAuthMiddleware(http.HandlerFunc(api.ListUserAPITokensHandler(c.dbConn))))
	mux.Handle("POST /api/v1/users/{id}/tokens", c.jwtAuthMiddleware(http.HandlerFunc(api.CreateUserAPITokenHandler(c.dbConn))))
	mux.Handle("POST /api/v1/users/{id}/tokens/{tokenid}/revoke", c.jwtAuthMiddleware(http.HandlerFunc(api.RevokeUserAPITokenHandler(c.dbConn))))
	mux.Handle("DELETE /api/v1/users/{id}/tokens/{tokenid}", c.jwtAuthMiddleware(http.HandlerFunc(api.DeleteUserAPITokenHandler(c.dbConn))))
	// SAML endpoints
	mux.Handle("GET /api/v1/saml/userinfo", http.HandlerFunc(api.SAMLUserInfoHandler))
	mux.Handle("GET /api/v1/saml/enabled", http.HandlerFunc(api.SAMLStatusHandler))
	// SAML config management (admin only)
	mux.Handle("GET /api/v1/saml/config", c.jwtAuthMiddleware(c.adminOnly(api.SAMLConfigAPIHandler(c.dbConn))))
	mux.Handle("PUT /api/v1/saml/config", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.SAMLConfigAPIHandler(c.dbConn)))))
	mux.Handle("POST /api/v1/saml/upload_sp_keycert", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(http.HandlerFunc(api.SAMLUploadSPKeyCertHandler)))))
}

// registerSettingsRoutes registers the scheduler config and DSC settings API
// endpoints (admin only).
func (c *webRouteCtx) registerSettingsRoutes() {
	mux := c.mux
	mux.Handle("GET /api/v1/scheduler/config", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerConfigAPIHandler(c.dbConn))))
	mux.Handle("PUT /api/v1/scheduler/config", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerConfigAPIHandler(c.dbConn))))
	mux.Handle("GET /api/v1/tokens", c.jwtAuthMiddleware(c.adminOnly(api.ListOpenAPITokensHandler(c.dbConn))))
	mux.Handle("GET /api/v1/authentication/settings", c.jwtAuthMiddleware(c.adminOnly(api.AuthenticationSettingsHandler(c.dbConn))))
	mux.Handle("PUT /api/v1/authentication/settings", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.AuthenticationSettingsHandler(c.dbConn)))))
	mux.Handle("GET /api/v1/dsc/settings", c.jwtAuthMiddleware(c.adminOnly(api.DscSettingsAPIHandler(c.dbConn))))
	mux.Handle("PUT /api/v1/dsc/settings", c.jwtAuthMiddleware(c.adminOnly(api.DscSettingsAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/dsc/settings/persistent-rule/apply", c.jwtAuthMiddleware(c.adminOnly(api.PersistentRuleApplyHandler(c.dbConn))))
	mux.Handle("POST /api/v1/dsc/settings/non-persistent-rule/apply", c.jwtAuthMiddleware(c.adminOnly(api.NonPersistentRuleApplyHandler(c.dbConn))))
}

// registerGroupRoutes registers the deployment-group (ring) endpoints, admin
// only.
func (c *webRouteCtx) registerGroupRoutes() {
	mux := c.mux
	// The groups LIST is readable by any authenticated user so the Deployment
	// rings screen is usable read-only by a `user` role. All writes (create,
	// update, delete, rules, members, sync, forced assignment) stay admin only.
	mux.Handle("GET /api/v1/groups", c.jwtAuthMiddleware(api.GroupListHandler(c.groupStore)))
	mux.Handle("GET /api/v1/groups/overlaps", c.jwtAuthMiddleware(c.adminOnly(api.GroupOverlapsHandler(c.groupStore))))
	mux.Handle("POST /api/v1/groups", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.GroupCreateHandler(c.groupStore)))))
	mux.Handle("GET /api/v1/groups/{id}", c.jwtAuthMiddleware(c.adminOnly(api.GroupGetHandler(c.groupStore))))
	mux.Handle("POST /api/v1/groups/{id}/sync", c.jwtAuthMiddleware(c.adminOnly(api.GroupSyncHandler(c.groupStore))))
	mux.Handle("PUT /api/v1/groups/{id}", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.GroupUpdateHandler(c.groupStore)))))
	mux.Handle("DELETE /api/v1/groups/{id}", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.GroupDeleteHandler(c.groupStore)))))
	mux.Handle("GET /api/v1/groups/{id}/rules", c.jwtAuthMiddleware(c.adminOnly(api.GroupRulesListHandler(c.groupStore))))
	mux.Handle("POST /api/v1/groups/{id}/rules", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.GroupRuleCreateHandler(c.groupStore)))))
	mux.Handle("PUT /api/v1/groups/rules/{ruleId}", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.GroupRuleUpdateHandler(c.groupStore)))))
	mux.Handle("DELETE /api/v1/groups/rules/{ruleId}", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.GroupRuleDeleteHandler(c.groupStore)))))
	mux.Handle("GET /api/v1/groups/{id}/members", c.jwtAuthMiddleware(c.adminOnly(api.GroupMembersListHandler(c.groupStore))))
	mux.Handle("GET /api/v1/groups/orphaned", c.jwtAuthMiddleware(c.adminOnly(api.OrphanedGroupGetHandler(c.groupStore))))
	mux.Handle("GET /api/v1/groups/orphaned/members", c.jwtAuthMiddleware(c.adminOnly(api.OrphanedMembersListHandler(c.groupStore))))
	mux.Handle("GET /api/v1/agents/{id}/group", c.jwtAuthMiddleware(c.adminOnly(api.AgentGroupGetHandler(c.groupStore))))
	mux.Handle("PUT /api/v1/agents/{id}/group", c.jwtAuthMiddleware(c.adminOnly(api.AgentGroupSetHandler(c.groupStore))))
}

// registerRolloutRoutes registers the progressive rollout (ring / gate)
// endpoints. The overview and gate events are readable by any authenticated
// user; mutations are admin only (enforced here and defense-in-depth in the
// handler).
func (c *webRouteCtx) registerRolloutRoutes() {
	mux := c.mux
	mux.Handle("PUT /api/v1/rollout/pause", c.jwtAuthMiddleware(c.adminOnly(api.RolloutPauseHandler(c.rolloutStore))))
	mux.Handle("GET /api/v1/rollout", c.jwtAuthMiddleware(api.RolloutOverviewHandler(c.rolloutStore)))
	mux.Handle("GET /api/v1/rollout/gates/{id}/events", c.jwtAuthMiddleware(api.RolloutGateEventsHandler(c.rolloutStore)))
	mux.Handle("POST /api/v1/rollout/gates/{id}/force", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.RolloutGateForceHandler(c.rolloutStore)))))
	mux.Handle("POST /api/v1/rollout/gates/{id}/freeze", c.jwtAuthMiddleware(c.adminOnly(api.RolloutGateFreezeHandler(c.rolloutStore))))
	mux.Handle("POST /api/v1/rollout/gates/{id}/unfreeze", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.RolloutGateUnfreezeHandler(c.rolloutStore)))))
	mux.Handle("POST /api/v1/rollout/gates/{id}/approve", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.RolloutGateApproveHandler(c.rolloutStore)))))
	mux.Handle("POST /api/v1/rollout/gates/{id}/unapprove", c.jwtAuthMiddleware(c.adminOnly(api.RolloutGateUnapproveHandler(c.rolloutStore))))
	mux.Handle("PUT /api/v1/rollout/groups/{id}/policy", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.RolloutPolicyHandler(c.rolloutStore)))))
	mux.Handle("GET /api/v1/rollout/groups/{id}/dependencies", c.jwtAuthMiddleware(api.RolloutDependenciesHandler(c.rolloutStore)))
	mux.Handle("POST /api/v1/rollout/groups/{id}/dependencies", c.jwtAuthMiddleware(c.adminOnly(api.RolloutDependencyAddHandler(c.rolloutStore))))
	mux.Handle("DELETE /api/v1/rollout/groups/{id}/dependencies/{depId}", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(api.RolloutDependencyRemoveHandler(c.rolloutStore)))))
}

// registerSchedulerRoutes registers the scheduler task list/history (readable by
// any authenticated user) and the manual run endpoints (admin only).
func (c *webRouteCtx) registerSchedulerRoutes() {
	mux := c.mux
	mux.Handle("GET /api/v1/scheduler/tasks", c.jwtAuthMiddleware(api.SchedulerTasksAPIHandler(c.dbConn)))
	mux.Handle("GET /api/v1/scheduler/tasks/{task}/history", c.jwtAuthMiddleware(api.SchedulerTaskHistoryAPIHandler(c.dbConn)))
	mux.Handle("POST /api/v1/scheduler/cleanup/run", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerRunCleanupAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/scheduler/release-check/run", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerRunReleaseCheckAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/scheduler/configuration-repo/run", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerRunConfigurationRepoAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/scheduler/configuration-repo/stop", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerStopConfigurationRepoAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/scheduler/agent-purge/run", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerRunAgentPurgeAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/scheduler/configuration-version-cleanup/run", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerRunConfigurationVersionCleanupAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/scheduler/ephemeral-node-cleanup/run", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerRunEphemeralNodeCleanupAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/scheduler/logs/cleanup/run", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerRunLogCleanupAPIHandler(c.dbConn))))
	mux.Handle("POST /api/v1/scheduler/index-maintenance/run", c.jwtAuthMiddleware(c.adminOnly(api.SchedulerRunIndexMaintenanceAPIHandler(c.dbConn))))
}

// registerSamlDispatchRoutes registers the admin web pages for SAML, scheduler,
// DSC settings, and the Deployment rings screen (groups + rollout tabs), plus
// the LIVE SAML middleware dispatch.
func (c *webRouteCtx) registerSamlDispatchRoutes() {
	mux := c.mux
	// Web UI for SAML config (admin only)
	mux.Handle("GET /web/saml_config", web.WebJWTAuthMiddleware(c.dbConn, middleware.WebAdminOnly(c.dbConn, c.renderDenied)(http.HandlerFunc(web.WebSAMLConfigHandler))))
	mux.Handle("GET /web/scheduler", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebSchedulerConfigHandler)))
	mux.Handle("GET /web/admin/dsc_settings", web.WebJWTAuthMiddleware(c.dbConn, middleware.WebAdminOnly(c.dbConn, c.renderDenied)(http.HandlerFunc(web.WebDscSettingsHandler))))
	// "Deployment rings" menu: one sidebar entry with two tabs. The Groups
	// management tab (/web/rings/groups) is readable by any authenticated user
	// (read-only for the `user` role); the group edit page stays admin only.
	mux.Handle("GET /web/rings/groups", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebGroupsHandler)))
	mux.Handle("GET /web/rings/groups/{id}", web.WebJWTAuthMiddleware(c.dbConn, middleware.WebAdminOnly(c.dbConn, c.renderDenied)(http.HandlerFunc(web.WebGroupEditHandler))))
	// Progressive rollout tracking screen: readable by any authenticated user;
	// mutating controls are hidden for non-admin and refused by the API
	// (defense in depth).
	mux.Handle("GET /web/rings/rollout", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebRolloutHandler)))
	mux.Handle("GET /web/rings/rollout/{id}", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebRolloutRingHandler)))
	// The old /web/admin/groups and /web/admin/rollout paths were replaced by the
	// Deployment rings tabs. Keep redirects so bookmarks and old links still
	// land on the consolidated screen instead of a 404.
	mux.Handle("GET /web/admin/groups", redirectOldRingsPath("/web/admin/groups", "/web/rings/groups"))
	mux.Handle("GET /web/admin/groups/", redirectOldRingsPath("/web/admin/groups", "/web/rings/groups"))
	mux.Handle("GET /web/admin/rollout", redirectOldRingsPath("/web/admin/rollout", "/web/rings/rollout"))
	mux.Handle("GET /web/admin/rollout/", redirectOldRingsPath("/web/admin/rollout", "/web/rings/rollout"))
	// SAML endpoints dispatch through the LIVE runtime middleware (see
	// auth.CurrentSamlMiddleware). Disabling SAML or rotating IdP trust at
	// runtime therefore takes effect immediately.
	mux.HandleFunc("/saml/", samlServeCurrent)
}

// registerAgentRoutes registers the agent list/search/bulk/config/report and
// error-group/drift endpoints.
func (c *webRouteCtx) registerAgentRoutes() {
	mux := c.mux
	mux.Handle("GET /api/v1/agents", c.jwtAuthMiddleware(api.GetAgentsHandler(c.dbConn)))
	mux.Handle("GET /api/v1/agents/export", c.jwtAuthMiddleware(c.adminOnly(api.ExportAgentsCSVHandler(c.dbConn))))
	mux.Handle("GET /api/v1/search", c.jwtAuthMiddleware(api.GlobalSearchHandler(c.dbConn)))
	mux.Handle("GET /api/v1/agents/tags/options", c.jwtAuthMiddleware(api.AgentTagsOptionsHandler(c.tagStore)))
	mux.Handle("POST /api/v1/agents/bulk/recompile", c.jwtAuthMiddleware(c.adminOnly(api.BulkAgentsRecompileHandler(c.nodeStore))))
	mux.Handle("POST /api/v1/agents/bulk/trash", c.jwtAuthMiddleware(c.adminOnly(api.BulkAgentsTrashHandler(c.nodeStore))))
	mux.Handle("POST /api/v1/agents/bulk/restore", c.jwtAuthMiddleware(c.adminOnly(api.BulkAgentsRestoreHandler(c.nodeStore))))
	mux.Handle("PUT /api/v1/agents/bulk/tags", c.jwtAuthMiddleware(c.adminOnly(api.BulkAgentsTagsHandler(c.tagStore))))
	mux.Handle("POST /api/v1/agents/preenroll", c.jwtAuthMiddleware(c.adminOnly(api.PreEnrollAgentHandler(c.dbConn))))
	mux.Handle("GET /api/v1/agents/{id}/configs", c.jwtAuthMiddleware(api.AgentConfigsAPIHandler(c.nodeStore)))
	mux.Handle("POST /api/v1/agents/{id}/configs", c.jwtAuthMiddleware(api.AgentConfigsAPIHandlerPostDelete(c.dbConn)))
	mux.Handle("DELETE /api/v1/agents/{id}/configs", c.jwtAuthMiddleware(api.AgentConfigsAPIHandlerPostDelete(c.dbConn)))
	mux.Handle("GET /api/v1/agents/{id}/reports", c.jwtAuthMiddleware(api.AgentReportsListHandler(c.dbConn)))
	mux.Handle("GET /api/v1/agents/{id}/reports/export", c.jwtAuthMiddleware(api.ExportAgentReportsCSVHandler(c.dbConn)))
	mux.Handle("GET /api/v1/agents/{id}/reports/latest", c.jwtAuthMiddleware(api.AgentReportsLatestHandler(c.nodeStore)))
	mux.Handle("GET /api/v1/agents/{id}/reports/{jobid}", c.jwtAuthMiddleware(api.AgentReportsByJobIdHandler(c.nodeStore)))
	mux.Handle("GET /api/v1/agents/{id}", c.jwtAuthMiddleware(api.AgentByIdAPIHandler(c.nodeStore)))
	mux.Handle("GET /api/v1/error_groups", c.jwtAuthMiddleware(api.ErrorGroupsListHandler(c.dbConn)))
	mux.Handle("GET /api/v1/error_groups/{fingerprint}", c.jwtAuthMiddleware(api.ErrorGroupGetHandler(c.dbConn)))
	mux.Handle("GET /api/v1/error_groups/{fingerprint}/nodes", c.jwtAuthMiddleware(api.ErrorGroupNodesHandler(c.dbConn)))
	mux.Handle("PUT /api/v1/error_groups/{fingerprint}", c.jwtAuthMiddleware(c.adminOnly(api.ErrorGroupUpdateHandler(c.dbConn))))
	mux.Handle("PUT /api/v1/error_groups/{fingerprint}/archive", c.jwtAuthMiddleware(c.adminOnly(api.ErrorGroupArchiveHandler(c.dbConn))))
	mux.Handle("GET /api/v1/drift_events", c.jwtAuthMiddleware(api.DriftEventsListHandler(c.dbConn)))
}

// registerModulePropertyConfigRoutes registers the notifications, modules,
// properties and configuration-model endpoints.
func (c *webRouteCtx) registerModulePropertyConfigRoutes() {
	mux := c.mux
	// Reviewable security notifications (tray + admin page).
	mux.Handle("GET /api/v1/notifications/summary", c.jwtAuthMiddleware(api.SecurityNotificationSummaryHandler(c.dbConn)))
	mux.Handle("GET /api/v1/notifications", c.jwtAuthMiddleware(c.adminOnly(api.SecurityNotificationListHandler(c.dbConn))))
	mux.Handle("PUT /api/v1/notifications/{id}", c.jwtAuthMiddleware(c.adminOnly(api.SecurityNotificationAcknowledgeHandler(c.dbConn))))
	mux.Handle("POST /api/v1/modules/upload", c.jwtAuthMiddleware(http.HandlerFunc(api.ModuleUploadHandler(c.dbConn))))
	mux.Handle("GET /api/v1/modules", c.jwtAuthMiddleware(http.HandlerFunc(api.ModuleListHandler(c.dbConn))))
	mux.Handle("DELETE /api/v1/modules/delete", c.jwtAuthMiddleware(http.HandlerFunc(api.ModuleDeleteHandler(c.dbConn))))
	mux.Handle("GET /api/v1/properties", c.jwtAuthMiddleware(api.PropertiesListHandler(c.dbConn)))
	mux.Handle("POST /api/v1/properties", c.jwtAuthMiddleware(api.PropertiesCreateHandler(c.dbConn)))
	mux.Handle("GET /api/v1/properties/{id}", c.jwtAuthMiddleware(api.PropertiesGetHandler(c.dbConn)))
	mux.Handle("PUT /api/v1/properties/{id}", c.jwtAuthMiddleware(api.PropertiesUpdateHandler(c.dbConn)))
	mux.Handle("DELETE /api/v1/properties/{id}", c.jwtAuthMiddleware(api.PropertiesDeleteHandler(c.dbConn)))
	mux.Handle("POST /api/v1/configuration_models", c.jwtAuthMiddleware(api.CreateConfigurationModelHandler(c.dbConn)))
	mux.Handle("GET /api/v1/configuration_models", c.jwtAuthMiddleware(api.ListConfigurationModelsHandler(c.dbConn)))
	mux.Handle("GET /api/v1/configuration_models/{id}", c.jwtAuthMiddleware(api.GetConfigurationModelHandler(c.dbConn)))
	mux.Handle("PUT /api/v1/configuration_models/{id}", c.jwtAuthMiddleware(api.UpdateConfigurationModelHandler(c.dbConn)))
	mux.Handle("DELETE /api/v1/configuration_models", c.jwtAuthMiddleware(api.DeleteConfigurationModelHandler(c.dbConn)))
}

// registerAuthRoutes registers the login/logout endpoints and the SAML login
// dispatch.
func (c *webRouteCtx) registerAuthRoutes() {
	mux := c.mux
	mux.Handle("POST /api/v1/login", api.LoginHandler(c.dbConn))
	mux.Handle("POST /api/v1/logout", api.LogoutHandler(c.dbConn))
	mux.Handle("POST /api/v1/session/refresh", c.jwtAuthMiddleware(http.HandlerFunc(api.SessionRefreshHandler(c.dbConn))))
	mux.HandleFunc("/web/login", WebLoginHandler)
	mux.Handle("/web/login/saml", samlRequireAccount(web.SAMLSingleUse(web.SAMLLoginHandler(c.dbConn))))
	mux.HandleFunc("/saml/login", samlServeCurrent)
	mux.HandleFunc("/saml/acs", samlServeCurrent)
	mux.HandleFunc("/saml/metadata", samlServeCurrent)
}

// registerWebStaticRoutes registers the web GUI pages and the static asset
// handler under /web/.
func (c *webRouteCtx) registerWebStaticRoutes() {
	mux := c.mux
	mux.Handle("/web", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebIndexHandler)))
	mux.Handle("/web/nodes", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebNodesHandler)))
	// Custom static file handler to prevent directory listing under /web/
	mux.Handle("/web/", http.StripPrefix("/web/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath := strings.TrimSpace(r.URL.Path)
		if requestedPath == "" || requestedPath == "/" {
			web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebIndexHandler)).ServeHTTP(w, r)
			return
		}

		cleanPath := path.Clean("/" + requestedPath)
		relativePath := strings.TrimPrefix(cleanPath, "/")
		if relativePath == "" || relativePath == "." || strings.Contains(relativePath, "..") || strings.HasSuffix(relativePath, "/") {
			web.NotFoundHandler(w, r)
			return
		}
		// Static assets are file resources. Reject extension-less paths to avoid directory probing.
		if path.Ext(relativePath) == "" {
			web.NotFoundHandler(w, r)
			return
		}

		// App-owned assets (web/*.js, style.css, favicon.svg, fr-FR.json, ...)
		// change with every release, so they re-validate on each load (304 if
		// unchanged, otherwise the new file). This avoids phantom bugs like
		// "NaN j" caused by an old nodes.js left in cache.
		//
		// Vendored third-party libraries under /web/vendor/ are pinned to a
		// fixed version and only change between releases, so they get a long
		// max-age instead of re-validating on every page navigation.
		w.Header().Set("Cache-Control", cacheControlForAsset(relativePath, staticassets.IsVersioned(r)))

		r.URL.Path = "/" + relativePath
		c.webStatic.ServeHTTP(w, r)
	})))
	mux.Handle("/web/node/", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebNodeHandler)))
	mux.Handle("/web/modules", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebModulesHandler)))
	mux.Handle("/web/configuration_model", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebConfigurationModelHandler)))
	mux.Handle("/web/errors", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebErrorGroupsHandler)))
	mux.Handle("/templates/properties.tmpl", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebPropertiesHandler)))
	mux.Handle("/web/users", web.WebJWTAuthMiddleware(c.dbConn, middleware.WebAdminOnly(c.dbConn, c.renderDenied)(http.HandlerFunc(WebUsersHandler))))
	mux.Handle("/web/user_edit", web.WebJWTAuthMiddleware(c.dbConn, middleware.WebAdminOnly(c.dbConn, c.renderDenied)(http.HandlerFunc(WebUserEditHandler))))
	mux.Handle("/web/user_password", web.WebJWTAuthMiddleware(c.dbConn, middleware.WebAdminOnly(c.dbConn, c.renderDenied)(http.HandlerFunc(WebUserPasswordHandler))))
}

// registerUserRoutes registers the user CRUD endpoints (admin only).
func (c *webRouteCtx) registerUserRoutes() {
	mux := c.mux
	mux.Handle("GET /api/v1/user_roles", c.jwtAuthMiddleware(c.adminOnly(http.HandlerFunc(api.UserRolesHandler()))))
	mux.Handle("POST /api/v1/users/{id}/password", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(http.HandlerFunc(api.ChangeUserPasswordHandler(c.dbConn))))))
	mux.Handle("GET /api/v1/users", c.jwtAuthMiddleware(c.adminOnly(http.HandlerFunc(api.ListUsersHandler(c.dbConn)))))
	mux.Handle("GET /api/v1/users/{id}", c.jwtAuthMiddleware(c.adminOnly(http.HandlerFunc(api.GetUserHandler(c.dbConn)))))
	mux.Handle("POST /api/v1/users", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(http.HandlerFunc(api.CreateUserHandler(c.dbConn))))))
	mux.Handle("PUT /api/v1/users/{id}", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(http.HandlerFunc(api.UpdateUserHandler(c.dbConn))))))
	mux.Handle("DELETE /api/v1/users/{id}", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(http.HandlerFunc(api.DeleteUserHandler(c.dbConn))))))
	mux.Handle("POST /api/v1/users/{id}/active", c.jwtAuthMiddleware(c.adminOnly(c.consoleOnly(http.HandlerFunc(api.SetUserActiveHandler(c.dbConn))))))
}

// registerAgentDetailRoutes registers the per-agent detail endpoints (tags,
// audit, recompile, rotation, trash/restore/purge, persistent, maintenance,
// re-registration) and the configuration-model detail/diff/revert/download
// endpoints.
func (c *webRouteCtx) registerAgentDetailRoutes() {
	mux := c.mux
	// API tags agents
	mux.Handle("GET /api/v1/agents/{id}/tags", c.jwtAuthMiddleware(api.AgentTagsListHandler(c.tagStore)))
	mux.Handle("PUT /api/v1/agents/{id}/tags", c.jwtAuthMiddleware(c.adminOnly(api.AgentTagsSetHandler(c.tagStore))))
	mux.Handle("DELETE /api/v1/agents/{id}/tags", c.jwtAuthMiddleware(c.adminOnly(api.AgentTagsDeleteHandler(c.tagStore))))
	mux.Handle("GET /api/v1/agents/{id}/audit", c.jwtAuthMiddleware(c.adminOnly(api.AgentAuditListHandler(c.auditStore))))
	mux.Handle("POST /api/v1/agents/{id}/recompile", c.jwtAuthMiddleware(c.adminOnly(api.AgentRecompileHandler(c.nodeStore))))
	mux.Handle("POST /api/v1/agents/{id}/rotate-certificate", c.jwtAuthMiddleware(c.adminOnly(api.AgentRotateCertificateHandler(c.dbConn))))
	mux.Handle("DELETE /api/v1/agents/{id}/rotate-certificate", c.jwtAuthMiddleware(c.adminOnly(api.AgentRotateCertificateHandler(c.dbConn))))
	mux.Handle("POST /api/v1/agents/{id}/restore", c.jwtAuthMiddleware(c.adminOnly(api.RestoreNodeHandler(c.dbConn))))
	mux.Handle("POST /api/v1/agents/{id}/purge", c.jwtAuthMiddleware(c.adminOnly(api.PurgeNodeHandler(c.dbConn))))
	// Re-registration of persistent nodes
	mux.Handle("PUT /api/v1/agents/{id}/persistent", c.jwtAuthMiddleware(c.adminOnly(api.SetAgentPersistentHandler(c.dbConn))))
	mux.Handle("PUT /api/v1/agents/{id}/maintenance", c.jwtAuthMiddleware(c.adminOnly(api.SetAgentMaintenanceHandler(c.dbConn))))
	mux.Handle("POST /api/v1/agents/{id}/approve-reregistration", c.jwtAuthMiddleware(c.adminOnly(api.ApproveReregistrationHandler(c.dbConn))))
	mux.Handle("POST /api/v1/agents/{id}/reject-reregistration", c.jwtAuthMiddleware(c.adminOnly(api.RejectReregistrationHandler(c.dbConn))))
	mux.Handle("POST /api/v1/agents/{id}/reregistration-window", c.jwtAuthMiddleware(c.adminOnly(api.SetReregistrationWindowHandler(c.dbConn))))
	// Configuration detail (API and Web)
	mux.Handle("GET /api/v1/configuration_models/{id}/detail", c.jwtAuthMiddleware(api.GetConfigurationModelDetailHandler(c.dbConn)))
	mux.Handle("GET /api/v1/configuration_models/{id}/diff", c.jwtAuthMiddleware(api.ConfigurationModelDiffHandler(c.dbConn)))
	mux.Handle("POST /api/v1/configuration_models/{id}/revert", c.jwtAuthMiddleware(c.adminOnly(api.ConfigurationModelRevertHandler(c.dbConn))))
	mux.Handle("GET /api/v1/configuration_models/{id}/download", c.jwtAuthMiddleware(api.DownloadConfigurationModelHandler(c.dbConn)))
	mux.Handle("/web/configuration_model/", web.WebJWTAuthMiddleware(c.dbConn, http.HandlerFunc(web.WebConfigurationModelDetailHandler)))
	mux.Handle("GET /api/v1/modules/{name}", c.jwtAuthMiddleware(api.GetModuleVersionHandler(c.dbConn)))
	mux.Handle("DELETE /api/v1/agents/{id}", c.jwtAuthMiddleware(c.adminOnly(api.DeleteNodeHandler(c.dbConn))))
}

// registerAuditRoutes registers the audit list/filter/export and the admin
// notification web pages.
func (c *webRouteCtx) registerAuditRoutes() {
	mux := c.mux
	mux.Handle("/web/admin/audit", web.WebJWTAuthMiddleware(c.dbConn, middleware.WebAdminOnly(c.dbConn, c.renderDenied)(http.HandlerFunc(web.WebAuditHandler))))
	mux.Handle("/web/admin/notifications", web.WebJWTAuthMiddleware(c.dbConn, middleware.WebAdminOnly(c.dbConn, c.renderDenied)(http.HandlerFunc(web.WebSecurityNotificationsHandler))))
	mux.Handle("GET /api/v1/audit", c.jwtAuthMiddleware(c.adminOnly(api.AuditListHandler(c.auditStore))))
	mux.Handle("GET /api/v1/audit/filters", c.jwtAuthMiddleware(c.adminOnly(api.AuditFilterOptionsHandler(c.auditStore))))
	mux.Handle("GET /api/v1/audit/export", c.jwtAuthMiddleware(c.adminOnly(api.AuditExportCSVHandler(c.auditStore))))
	mux.Handle("GET /api/v1/audit/export/json", c.jwtAuthMiddleware(c.adminOnly(api.AuditExportJSONHandler(c.auditStore))))
}

// RegisterWebRoutes sets up all web/API endpoints on the provided mux
func RegisterWebRoutes(mux *http.ServeMux, dbConn *sql.DB, jwtAuthMiddleware func(http.Handler) http.Handler, samlMiddleware http.Handler, webFS fs.FS) {
	// Per-domain stores (OPT6/F24), built here and injected into the handlers so
	// they hold no sql.DB handle and never reach for the process-wide pool.
	driver := ""
	if config.Current != nil {
		driver = config.Current.Database.Driver
	}
	nodeStore := store.NewNodeStore(dbConn, driver)
	tagStore := store.NewTagStore(dbConn, driver)
	groupStore := store.NewGroupStore(dbConn, driver)
	rolloutStore := store.NewRolloutStore(dbConn, driver)
	auditStore := store.NewAuditStore(dbConn, driver)

	// Handler for the admin audit page. Admin-only middleware for user
	// management: the user is already authenticated (jwtAuthMiddleware runs
	// first), so being refused here means "authenticated but not admin". Return
	// 403, not 401: the web client treats any 401 as an expired/invalid session
	// and force-redirects to login, which would log the user out on every denied
	// admin action.
	adminOnly := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !auth.IsAdmin(r, dbConn) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}

	// Render access denied page. It is rendered with an explicit empty active
	// menu so the sidebar highlights no item: the page should not reveal which
	// admin route the user attempted to reach.
	renderDenied := func(w http.ResponseWriter, r *http.Request) {
		web.RenderPageWithMenu(w, r, "access_denied.tmpl", "Access Denied", "")
	}
	_ = samlMiddleware

	webStatic := http.FileServer(http.FS(webFS))
	c := &webRouteCtx{
		mux:               mux,
		dbConn:            dbConn,
		jwtAuthMiddleware: jwtAuthMiddleware,
		webFS:             webFS,
		adminOnly:         adminOnly,
		consoleOnly:       func(next http.Handler) http.Handler { return api.ConsoleReleaseOnly(dbConn, next) },
		renderDenied:      renderDenied,
		nodeStore:         nodeStore,
		tagStore:          tagStore,
		groupStore:        groupStore,
		rolloutStore:      rolloutStore,
		auditStore:        auditStore,
		webStatic:         webStatic,
	}

	c.registerCoreRoutes()
	c.registerTokenAndSAMLRoutes()
	c.registerSettingsRoutes()
	c.registerGroupRoutes()
	c.registerRolloutRoutes()
	c.registerSchedulerRoutes()
	c.registerSamlDispatchRoutes()
	c.registerAgentRoutes()
	c.registerModulePropertyConfigRoutes()
	c.registerAuthRoutes()
	c.registerWebStaticRoutes()
	c.registerUserRoutes()
	c.registerAgentDetailRoutes()
	c.registerAuditRoutes()
}

// redirectOldRingsPath redirects a legacy /web/admin/groups (or /web/admin/
// rollout) path to its consolidated /web/rings/... equivalent, preserving any
// trailing sub-path (e.g. /web/admin/groups/12 -> /web/rings/groups/12). It is
// a 301 so bookmarks and search engine caches update, but the browser (and the
// shared assets under /web/) are unaffected.
func redirectOldRingsPath(oldPrefix, newPrefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		newPath := newPrefix
		if strings.HasPrefix(r.URL.Path, oldPrefix) {
			newPath = newPrefix + strings.TrimPrefix(r.URL.Path, oldPrefix)
		}
		http.Redirect(w, r, newPath, http.StatusMovedPermanently)
	}
}

// refuseSaml answers a SAML request when there is no live middleware: SAML is disabled,
// or enabled while its IdP has not given its metadata yet.
func refuseSaml(w http.ResponseWriter, r *http.Request) {
	reason := "deny"
	if config.Current != nil && config.Current.SAML.Enabled {
		reason = "saml_unavailable"
	}
	http.Redirect(w, r, "/web/login?error="+reason, http.StatusFound)
}

// samlServeCurrent dispatches a SAML endpoint through the LIVE runtime
// middleware (auth.CurrentSamlMiddleware). When SAML is disabled at runtime the
// live middleware is nil, so the route fails closed (no SAML authentication
// path) instead of serving a stale middleware captured at startup.
func samlServeCurrent(w http.ResponseWriter, r *http.Request) {
	smw := auth.CurrentSamlMiddleware()
	if smw == nil {
		refuseSaml(w, r)
		return
	}
	smw.ServeHTTP(w, r)
}

// samlRequireAccount wraps a handler with the LIVE SAML middleware's
// RequireAccount, so the account requirement (and IdP trust) is always the
// current one. When SAML is disabled the route fails closed.
func samlRequireAccount(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		smw := auth.CurrentSamlMiddleware()
		if smw == nil {
			refuseSaml(w, r)
			return
		}
		smw.RequireAccount(handler).ServeHTTP(w, r)
	})
}
