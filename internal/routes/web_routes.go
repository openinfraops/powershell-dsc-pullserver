package routes

import (
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/handlers"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/middleware"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/staticassets"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"mime"
	"net/http"
	"path"
	"path/filepath"
	"strings"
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

// RegisterWebRoutes sets up all web/API endpoints on the provided mux
func RegisterWebRoutes(mux *http.ServeMux, dbConn *sql.DB, jwtAuthMiddleware func(http.Handler) http.Handler, samlMiddleware http.Handler) {
	// Handler for the admin audit page
	// Admin-only middleware for user management
	adminOnly := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !auth.IsAdmin(r, dbConn) {
				// The user is already authenticated (jwtAuthMiddleware runs
				// first), so being refused here means "authenticated but not
				// admin". Return 403, not 401: the web client treats any 401 as
				// an expired/invalid session and force-redirects to login, which
				// would log the user out on every denied admin action.
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}

	// Render access denied page (must be defined before use). It is rendered
	// with an explicit empty active menu so the sidebar highlights no item: the
	// page should not reveal which admin route the user attempted to reach.
	renderDenied := func(w http.ResponseWriter, r *http.Request) {
		handlers.RenderPageWithMenu(w, r, "access_denied.tmpl", "Access Denied", "")
	}
	// Endpoint for the list of available user role profiles
	mux.Handle("GET /api/v1/user_roles", jwtAuthMiddleware(http.HandlerFunc(handlers.UserRolesHandler())))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			http.Redirect(w, r, "/web", http.StatusFound)
			return
		}
		handlers.NotFoundHandler(w, r)
	})
	// Monitoring endpoints. /health is unauthenticated (for load balancers and
	// health checks); /metrics is gated by web_ui.metrics_token or a valid user
	// API token (the same {TOKEN_API} used by /api/v1/*).
	mux.Handle("GET /health", handlers.HealthHandler(dbConn))
	mux.Handle("GET /metrics", handlers.MetricsHandler(dbConn))
	exeDir, err := utils.ExePath()
	if err != nil {
		panic("Failed to get executable path: " + err.Error())
	}
	baseDir := filepath.Dir(exeDir)
	mux.Handle("GET /api/v1/about", jwtAuthMiddleware(http.HandlerFunc(handlers.AboutAPIHandler(dbConn))))
	mux.Handle("GET /api/v1/my", jwtAuthMiddleware(http.HandlerFunc(handlers.MyUserInfoHandler(dbConn))))
	mux.Handle("/web/profile", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.ProfileHandler)))
	// User API tokens
	mux.Handle("GET /api/v1/users/{id}/tokens", jwtAuthMiddleware(http.HandlerFunc(handlers.ListUserAPITokensHandler(dbConn))))
	mux.Handle("POST /api/v1/users/{id}/tokens", jwtAuthMiddleware(http.HandlerFunc(handlers.CreateUserAPITokenHandler(dbConn))))
	mux.Handle("POST /api/v1/users/{id}/tokens/{tokenid}/revoke", jwtAuthMiddleware(http.HandlerFunc(handlers.RevokeUserAPITokenHandler(dbConn))))
	mux.Handle("DELETE /api/v1/users/{id}/tokens/{tokenid}", jwtAuthMiddleware(http.HandlerFunc(handlers.DeleteUserAPITokenHandler(dbConn))))
	// SAML endpoints
	mux.Handle("GET /api/v1/saml/userinfo", http.HandlerFunc(handlers.SAMLUserInfoHandler))
	mux.Handle("GET /api/v1/saml/enabled", http.HandlerFunc(handlers.SAMLStatusHandler))
	// SAML config management (admin only)
	mux.Handle("GET /api/v1/saml/config", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SAMLConfigAPIHandler))))
	mux.Handle("PUT /api/v1/saml/config", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SAMLConfigAPIHandler))))
	mux.Handle("POST /api/v1/saml/upload_sp_keycert", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SAMLUploadSPKeyCertHandler))))
	mux.Handle("GET /api/v1/scheduler/config", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerConfigAPIHandler))))
	mux.Handle("PUT /api/v1/scheduler/config", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerConfigAPIHandler))))
	mux.Handle("GET /api/v1/dsc/settings", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.DscSettingsAPIHandler))))
	mux.Handle("PUT /api/v1/dsc/settings", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.DscSettingsAPIHandler))))
	mux.Handle("POST /api/v1/dsc/settings/persistent-rule/apply", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.PersistentRuleApplyHandler))))
	mux.Handle("POST /api/v1/dsc/settings/non-persistent-rule/apply", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.NonPersistentRuleApplyHandler))))
	// Deployment groups (rings) — admin only.
	mux.Handle("GET /api/v1/groups", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupListHandler))))
	mux.Handle("POST /api/v1/groups", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupCreateHandler))))
	mux.Handle("GET /api/v1/groups/{id}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupGetHandler))))
	mux.Handle("POST /api/v1/groups/{id}/sync", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupSyncHandler))))
	mux.Handle("PUT /api/v1/groups/{id}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupUpdateHandler))))
	mux.Handle("DELETE /api/v1/groups/{id}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupDeleteHandler))))
	mux.Handle("GET /api/v1/groups/{id}/rules", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupRulesListHandler))))
	mux.Handle("POST /api/v1/groups/{id}/rules", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupRuleCreateHandler))))
	mux.Handle("PUT /api/v1/groups/rules/{ruleId}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupRuleUpdateHandler))))
	mux.Handle("DELETE /api/v1/groups/rules/{ruleId}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupRuleDeleteHandler))))
	mux.Handle("GET /api/v1/groups/{id}/members", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GroupMembersListHandler))))
	mux.Handle("GET /api/v1/groups/orphaned", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.OrphanedGroupGetHandler))))
	mux.Handle("GET /api/v1/groups/orphaned/members", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.OrphanedMembersListHandler))))
	mux.Handle("GET /api/v1/agents/{id}/group", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AgentGroupGetHandler))))
	mux.Handle("PUT /api/v1/agents/{id}/group", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AgentGroupSetHandler))))

	// Progressive rollout (deployment rings / gate): the tracking overview and
	// gate history are readable by any authenticated user (the screen is shown
	// in the main nav to non-admin roles); force/freeze/policy/dependency
	// mutations are admin only, enforced both by the route middleware and in the
	// handler (defense in depth).
	mux.Handle("PUT /api/v1/rollout/pause", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.RolloutPauseHandler))))
	mux.Handle("GET /api/v1/rollout", jwtAuthMiddleware(http.HandlerFunc(handlers.RolloutOverviewHandler)))
	mux.Handle("GET /api/v1/rollout/gates/{id}/events", jwtAuthMiddleware(http.HandlerFunc(handlers.RolloutGateEventsHandler)))
	mux.Handle("POST /api/v1/rollout/gates/{id}/force", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.RolloutGateForceHandler))))
	mux.Handle("POST /api/v1/rollout/gates/{id}/freeze", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.RolloutGateFreezeHandler))))
	mux.Handle("POST /api/v1/rollout/gates/{id}/unfreeze", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.RolloutGateUnfreezeHandler))))
	mux.Handle("PUT /api/v1/rollout/groups/{id}/policy", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.RolloutPolicyHandler))))
	mux.Handle("GET /api/v1/rollout/groups/{id}/dependencies", jwtAuthMiddleware(http.HandlerFunc(handlers.RolloutDependenciesHandler)))
	mux.Handle("POST /api/v1/rollout/groups/{id}/dependencies", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.RolloutDependencyAddHandler))))
	mux.Handle("DELETE /api/v1/rollout/groups/{id}/dependencies/{depId}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.RolloutDependencyRemoveHandler))))
	// Scheduler tasks and history are read-only and visible to any authenticated
	// user; execution (POST .../run) and configuration (GET/PUT .../config, which
	// may contain secrets) stay admin-only.
	mux.Handle("GET /api/v1/scheduler/tasks", jwtAuthMiddleware(http.HandlerFunc(handlers.SchedulerTasksAPIHandler)))
	mux.Handle("GET /api/v1/scheduler/tasks/{task}/history", jwtAuthMiddleware(http.HandlerFunc(handlers.SchedulerTaskHistoryAPIHandler)))
	mux.Handle("POST /api/v1/scheduler/cleanup/run", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerRunCleanupAPIHandler))))
	mux.Handle("POST /api/v1/scheduler/release-check/run", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerRunReleaseCheckAPIHandler))))
	mux.Handle("POST /api/v1/scheduler/configuration-repo/run", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerRunConfigurationRepoAPIHandler))))
	mux.Handle("POST /api/v1/scheduler/agent-purge/run", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerRunAgentPurgeAPIHandler))))
	mux.Handle("POST /api/v1/scheduler/configuration-version-cleanup/run", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerRunConfigurationVersionCleanupAPIHandler))))
	mux.Handle("POST /api/v1/scheduler/ephemeral-node-cleanup/run", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerRunEphemeralNodeCleanupAPIHandler))))
	mux.Handle("POST /api/v1/scheduler/logs/cleanup/run", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerRunLogCleanupAPIHandler))))
	mux.Handle("POST /api/v1/scheduler/index-maintenance/run", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SchedulerRunIndexMaintenanceAPIHandler))))
	// Web UI for SAML config (admin only)
	mux.Handle("GET /web/saml_config", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(handlers.WebSAMLConfigHandler))))
	mux.Handle("GET /web/scheduler", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebSchedulerConfigHandler)))
	mux.Handle("GET /web/admin/dsc_settings", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(handlers.WebDscSettingsHandler))))
	mux.Handle("GET /web/admin/groups", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(handlers.WebGroupsHandler))))
	mux.Handle("GET /web/admin/groups/{id}", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(handlers.WebGroupEditHandler))))
	// Progressive rollout tracking screen: readable by any authenticated user
	// (shown in the main nav, not the admin menu); mutating controls are hidden
	// for non-admin and refused by the API (defense in depth).
	mux.Handle("GET /web/admin/rollout", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebRolloutHandler)))
	mux.Handle("GET /web/admin/rollout/{id}", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebRolloutRingHandler)))
	// SAML endpoints dispatch through the LIVE runtime middleware (see
	// auth.CurrentSamlMiddleware). Disabling SAML or rotating IdP trust at
	// runtime therefore takes effect immediately: when SAML is disabled these
	// routes stop serving and the SAML authentication path is revoked.
	mux.HandleFunc("/saml/", samlServeCurrent)
	// API REST endpoints (agents, configs, reports, modules, properties, configuration_models, users, login)
	mux.Handle("GET /api/v1/agents", jwtAuthMiddleware(http.HandlerFunc(handlers.GetAgentsHandler)))
	mux.Handle("GET /api/v1/agents/export", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.ExportAgentsCSVHandler))))
	mux.Handle("GET /api/v1/search", jwtAuthMiddleware(http.HandlerFunc(handlers.GlobalSearchHandler)))
	mux.Handle("GET /api/v1/agents/tags/options", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentTagsOptionsHandler)))
	mux.Handle("POST /api/v1/agents/bulk/recompile", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.BulkAgentsRecompileHandler))))
	mux.Handle("POST /api/v1/agents/bulk/trash", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.BulkAgentsTrashHandler))))
	mux.Handle("POST /api/v1/agents/bulk/restore", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.BulkAgentsRestoreHandler))))
	mux.Handle("PUT /api/v1/agents/bulk/tags", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.BulkAgentsTagsHandler))))
	mux.Handle("POST /api/v1/agents/preenroll", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.PreEnrollAgentHandler))))
	mux.Handle("GET /api/v1/agents/{id}/configs", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentConfigsAPIHandler)))
	mux.Handle("POST /api/v1/agents/{id}/configs", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentConfigsAPIHandlerPostDelete)))
	mux.Handle("DELETE /api/v1/agents/{id}/configs", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentConfigsAPIHandlerPostDelete)))
	mux.Handle("GET /api/v1/agents/{id}/reports", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentReportsListHandler)))
	mux.Handle("GET /api/v1/agents/{id}/reports/export", jwtAuthMiddleware(http.HandlerFunc(handlers.ExportAgentReportsCSVHandler)))
	mux.Handle("GET /api/v1/agents/{id}/reports/latest", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentReportsLatestHandler)))
	mux.Handle("GET /api/v1/agents/{id}/reports/{jobid}", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentReportsByJobIdHandler)))
	mux.Handle("GET /api/v1/agents/{id}", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentByIdAPIHandler)))
	mux.Handle("GET /api/v1/error_groups", jwtAuthMiddleware(http.HandlerFunc(handlers.ErrorGroupsListHandler)))
	mux.Handle("GET /api/v1/error_groups/{fingerprint}", jwtAuthMiddleware(http.HandlerFunc(handlers.ErrorGroupGetHandler)))
	mux.Handle("GET /api/v1/error_groups/{fingerprint}/nodes", jwtAuthMiddleware(http.HandlerFunc(handlers.ErrorGroupNodesHandler)))
	mux.Handle("PUT /api/v1/error_groups/{fingerprint}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.ErrorGroupUpdateHandler))))
	mux.Handle("PUT /api/v1/error_groups/{fingerprint}/archive", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.ErrorGroupArchiveHandler))))
	mux.Handle("GET /api/v1/drift_events", jwtAuthMiddleware(http.HandlerFunc(handlers.DriftEventsListHandler)))
	// Reviewable security notifications (tray + admin page).
	mux.Handle("GET /api/v1/notifications/summary", jwtAuthMiddleware(http.HandlerFunc(handlers.SecurityNotificationSummaryHandler)))
	mux.Handle("GET /api/v1/notifications", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SecurityNotificationListHandler))))
	mux.Handle("PUT /api/v1/notifications/{id}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SecurityNotificationAcknowledgeHandler))))
	mux.Handle("POST /api/v1/modules/upload", jwtAuthMiddleware(http.HandlerFunc(handlers.ModuleUploadHandler(dbConn))))
	mux.Handle("GET /api/v1/modules", jwtAuthMiddleware(http.HandlerFunc(handlers.ModuleListHandler(dbConn))))
	mux.Handle("DELETE /api/v1/modules/delete", jwtAuthMiddleware(http.HandlerFunc(handlers.ModuleDeleteHandler(dbConn))))
	mux.Handle("GET /api/v1/properties", jwtAuthMiddleware(http.HandlerFunc(handlers.PropertiesListHandler)))
	mux.Handle("POST /api/v1/properties", jwtAuthMiddleware(http.HandlerFunc(handlers.PropertiesCreateHandler)))
	mux.Handle("GET /api/v1/properties/{id}", jwtAuthMiddleware(http.HandlerFunc(handlers.PropertiesGetHandler)))
	mux.Handle("PUT /api/v1/properties/{id}", jwtAuthMiddleware(http.HandlerFunc(handlers.PropertiesUpdateHandler)))
	mux.Handle("DELETE /api/v1/properties/{id}", jwtAuthMiddleware(http.HandlerFunc(handlers.PropertiesDeleteHandler)))
	mux.Handle("POST /api/v1/configuration_models", jwtAuthMiddleware(http.HandlerFunc(handlers.CreateConfigurationModelHandler)))
	mux.Handle("GET /api/v1/configuration_models", jwtAuthMiddleware(http.HandlerFunc(handlers.ListConfigurationModelsHandler)))
	mux.Handle("GET /api/v1/configuration_models/{id}", jwtAuthMiddleware(http.HandlerFunc(handlers.GetConfigurationModelHandler)))
	mux.Handle("PUT /api/v1/configuration_models/{id}", jwtAuthMiddleware(http.HandlerFunc(handlers.UpdateConfigurationModelHandler)))
	mux.Handle("DELETE /api/v1/configuration_models", jwtAuthMiddleware(http.HandlerFunc(handlers.DeleteConfigurationModelHandler)))
	mux.Handle("POST /api/v1/login", handlers.LoginHandler(dbConn))
	mux.Handle("POST /api/v1/logout", handlers.LogoutHandler())
	mux.HandleFunc("/web/login", WebLoginHandler)
	mux.Handle("/web/login/saml", samlRequireAccount(handlers.SAMLLoginHandler(dbConn)))
	mux.HandleFunc("/saml/login", samlServeCurrent)
	mux.HandleFunc("/saml/acs", samlServeCurrent)
	mux.HandleFunc("/saml/metadata", samlServeCurrent)

	webStatic := http.FileServer(http.Dir(filepath.Join(baseDir, "web")))

	// Web GUI endpoints (login, index, static, node, modules, configuration_model, properties, users, user_edit, user_password)
	mux.Handle("/web", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebIndexHandler)))
	mux.Handle("/web/nodes", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebNodesHandler)))
	// Custom static file handler to prevent directory listing under /web/
	mux.Handle("/web/", http.StripPrefix("/web/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath := strings.TrimSpace(r.URL.Path)
		if requestedPath == "" || requestedPath == "/" {
			handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebIndexHandler)).ServeHTTP(w, r)
			return
		}

		cleanPath := path.Clean("/" + requestedPath)
		relativePath := strings.TrimPrefix(cleanPath, "/")
		if relativePath == "" || relativePath == "." || strings.Contains(relativePath, "..") || strings.HasSuffix(relativePath, "/") {
			handlers.NotFoundHandler(w, r)
			return
		}
		// Static assets are file resources. Reject extension-less paths to avoid directory probing.
		if path.Ext(relativePath) == "" {
			handlers.NotFoundHandler(w, r)
			return
		}

		// App-owned assets (web/*.js, style.css, favicon.svg, fr-FR.json, ...)
		// change with every release, so they re-validate on each load (304 if
		// unchanged, otherwise the new file). This avoids phantom bugs like
		// "NaN j" caused by an old nodes.js left in cache.
		//
		// Vendored third-party libraries under /web/vendor/ are pinned to a
		// fixed version and only change between releases, so they get a long
		// max-age instead of re-validating on every page navigation. Before the
		// offline vendoring the CDN served these with long-lived caching; after
		// vendoring the browser re-checked ~1.4MB of AdminLTE CSS on each visit,
		// which made page transitions feel slow.
		w.Header().Set("Cache-Control", cacheControlForAsset(relativePath, staticassets.IsVersioned(r)))

		r.URL.Path = "/" + relativePath
		webStatic.ServeHTTP(w, r)
	})))
	mux.Handle("/web/node/", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebNodeHandler)))
	mux.Handle("/web/modules", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebModulesHandler)))
	mux.Handle("/web/configuration_model", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebConfigurationModelHandler)))
	mux.Handle("/web/errors", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebErrorGroupsHandler)))
	mux.Handle("/templates/properties.tmpl", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebPropertiesHandler)))
	mux.Handle("/web/users", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(WebUsersHandler))))
	mux.Handle("/web/user_edit", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(WebUserEditHandler))))
	mux.Handle("/web/user_password", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(WebUserPasswordHandler))))
	mux.Handle("POST /api/v1/users/{id}/password", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.ChangeUserPasswordHandler(dbConn)))))
	mux.Handle("GET /api/v1/users", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.ListUsersHandler(dbConn)))))
	mux.Handle("GET /api/v1/users/{id}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.GetUserHandler(dbConn)))))
	mux.Handle("POST /api/v1/users", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.CreateUserHandler(dbConn)))))
	mux.Handle("PUT /api/v1/users/{id}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.UpdateUserHandler(dbConn)))))
	mux.Handle("DELETE /api/v1/users/{id}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.DeleteUserHandler(dbConn)))))
	mux.Handle("POST /api/v1/users/{id}/active", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SetUserActiveHandler(dbConn)))))
	// API tags agents
	mux.Handle("GET /api/v1/agents/{id}/tags", jwtAuthMiddleware(http.HandlerFunc(handlers.AgentTagsListHandler)))
	mux.Handle("PUT /api/v1/agents/{id}/tags", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AgentTagsSetHandler))))
	mux.Handle("DELETE /api/v1/agents/{id}/tags", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AgentTagsDeleteHandler))))
	mux.Handle("GET /api/v1/agents/{id}/audit", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AgentAuditListHandler))))
	mux.Handle("POST /api/v1/agents/{id}/recompile", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AgentRecompileHandler))))
	mux.Handle("POST /api/v1/agents/{id}/rotate-certificate", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AgentRotateCertificateHandler))))
	mux.Handle("DELETE /api/v1/agents/{id}/rotate-certificate", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AgentRotateCertificateHandler))))
	mux.Handle("POST /api/v1/agents/{id}/restore", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.RestoreNodeHandler))))
	mux.Handle("POST /api/v1/agents/{id}/purge", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.PurgeNodeHandler))))
	// Re-registration of persistent nodes (#87)
	mux.Handle("PUT /api/v1/agents/{id}/persistent", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SetAgentPersistentHandler))))
	mux.Handle("PUT /api/v1/agents/{id}/maintenance", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SetAgentMaintenanceHandler))))
	mux.Handle("POST /api/v1/agents/{id}/approve-reregistration", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.ApproveReregistrationHandler))))
	mux.Handle("POST /api/v1/agents/{id}/reregistration-window", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.SetReregistrationWindowHandler))))
	// Configuration detail (API and Web)
	mux.Handle("GET /api/v1/configuration_models/{id}/detail", jwtAuthMiddleware(http.HandlerFunc(handlers.GetConfigurationModelDetailHandler)))
	mux.Handle("GET /api/v1/configuration_models/{id}/diff", jwtAuthMiddleware(http.HandlerFunc(handlers.ConfigurationModelDiffHandler)))
	mux.Handle("POST /api/v1/configuration_models/{id}/revert", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.ConfigurationModelRevertHandler))))
	mux.Handle("GET /api/v1/configuration_models/{id}/download", jwtAuthMiddleware(http.HandlerFunc(handlers.DownloadConfigurationModelHandler)))
	mux.Handle("/web/configuration_model/", handlers.WebJWTAuthMiddleware(http.HandlerFunc(handlers.WebConfigurationModelDetailHandler)))
	mux.Handle("GET /api/v1/modules/{name}", jwtAuthMiddleware(http.HandlerFunc(handlers.GetModuleVersionHandler)))
	mux.Handle("DELETE /api/v1/agents/{id}", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.DeleteNodeHandler))))
	mux.Handle("/web/admin/audit", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(handlers.WebAuditHandler))))
	mux.Handle("/web/admin/notifications", handlers.WebJWTAuthMiddleware(middleware.WebAdminOnly(dbConn, renderDenied)(http.HandlerFunc(handlers.WebSecurityNotificationsHandler))))
	mux.Handle("GET /api/v1/audit", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AuditListHandler))))
	mux.Handle("GET /api/v1/audit/filters", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AuditFilterOptionsHandler))))
	mux.Handle("GET /api/v1/audit/export", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AuditExportCSVHandler))))
	mux.Handle("GET /api/v1/audit/export/json", jwtAuthMiddleware(adminOnly(http.HandlerFunc(handlers.AuditExportJSONHandler))))
}

// samlServeCurrent dispatches a SAML endpoint through the LIVE runtime
// middleware (auth.CurrentSamlMiddleware). When SAML is disabled at runtime the
// live middleware is nil, so the route fails closed (no SAML authentication
// path) instead of serving a stale middleware captured at startup.
func samlServeCurrent(w http.ResponseWriter, r *http.Request) {
	smw := auth.CurrentSamlMiddleware()
	if smw == nil {
		http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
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
			http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
			return
		}
		smw.RequireAccount(handler).ServeHTTP(w, r)
	})
}
