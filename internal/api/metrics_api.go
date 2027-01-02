package api

import (
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/buildinfo"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/monitor"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// MetricsHandler returns the GET /metrics endpoint (Prometheus text format).
//
// The endpoint is gated by a token. A caller is accepted when it presents
// either:
//   - the configured web_ui.metrics_token (via an "Authorization: Bearer
//     <token>" header), or
//   - a valid user API token (the same "Authorization: Token <token>" used by
//     the /api/v1/* endpoints), so a single {TOKEN_API} can scrape both the
//     REST API and /metrics.
//
// The token is accepted only in the Authorization header; the ?token=<token>
// query form is deliberately rejected because it leaks the credential into
// access logs and reverse-proxy logs (T8 hardening).
//
// No node names or secrets are exposed; the only label values are build
// version, compliance states, scheduler task keys and task statuses.
func MetricsHandler(dbConn *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validMetricsToken(r, metricsToken(), dbConn) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		renderMetrics(w, dbConn)
	})
}

// metricsToken reads the configured metrics token (web_ui.metrics_token).
func metricsToken() string {
	if config.Current == nil {
		return ""
	}
	return config.Current.WebUI.MetricsToken
}

// validMetricsToken reports whether the request presents a token accepted by
// /metrics. The token is read only from the Authorization header (Bearer
// <metrics_token> or Token <user API token>); the ?token=<token> query form is
// rejected because it leaks the credential into access and proxy logs (T8).
// A request is accepted when either:
//   - the presented token matches web_ui.metrics_token (Bearer header), or
//   - the presented token is a valid user API token (the same {TOKEN_API} used
//     by the /api/v1/* endpoints), so Zabbix/Prometheus can reuse one token.
func validMetricsToken(r *http.Request, expected string, dbConn *sql.DB) bool {
	provided := ""
	if auth := r.Header.Get("Authorization"); auth != "" {
		switch {
		case strings.HasPrefix(auth, "Bearer "):
			provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		case strings.HasPrefix(auth, "Token "):
			provided = strings.TrimSpace(strings.TrimPrefix(auth, "Token "))
		}
	}
	if provided == "" {
		return false
	}

	// 1. Match against the configured metrics token (constant-time).
	if expected != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1 {
		return true
	}

	// 2. Fall back to a valid user API token, so the same {TOKEN_API} used for
	//    /api/v1/* can also scrape /metrics.
	if userId, err := store.CheckAPIToken(dbConn, provided); err == nil && userId > 0 {
		// The owning user must still be active: disabling a user revokes API
		// token access used to scrape metrics too (GHSA-5x62).
		if store.IsUserActiveByID(dbConn, userId) {
			return true
		}
	}

	return false
}

// metricsData holds the DB-backed values gathered for one /metrics scrape so the
// exposition can be decomposed into per-family writers (F23: pure extraction, no
// logic change).
type metricsData struct {
	totalNodes             int
	states                 map[string]int
	stalestAge             int64
	tasks                  []store.SchedulerTaskInfo
	rebootPending          int
	rebootLoop             int
	rc                     store.ReleaseCheckState
	rolloutMetrics         store.RolloutMetrics
	errorGroupsByStatus    map[string]int
	errorGroupsNewByStatus map[string]int
	openGroupsByCategory   map[string]int
	apiTokens              store.APITokenCounts
}

// gatherMetricsData reads every DB-backed metric value first, so dbUp reflects
// whether the whole set of queries succeeded before any metric is emitted. This
// avoids emitting a metric family twice if one query fails after another
// succeeded.
func gatherMetricsData(dbConn *sql.DB) (metricsData, bool) {
	d := metricsData{}
	dbUp := true

	if n, err := store.CountAgents(dbConn); err == nil {
		d.totalNodes = n
	} else {
		dbUp = false
	}
	if st, err := store.AgentsByState(dbConn); err == nil {
		d.states = st
	} else {
		dbUp = false
	}
	if age, err := store.StalestLastReportAge(dbConn, time.Now()); err == nil {
		d.stalestAge = age
	} else {
		dbUp = false
	}
	if t, err := store.ListSchedulerTasks(dbConn); err == nil {
		d.tasks = t
	} else {
		dbUp = false
	}
	if n, err := store.CountRebootPending(dbConn); err == nil {
		d.rebootPending = n
	} else {
		dbUp = false
	}
	if n, err := store.CountRebootLoop(dbConn); err == nil {
		d.rebootLoop = n
	} else {
		dbUp = false
	}
	rc, rcErr := store.GetReleaseCheckState(dbConn)
	if rcErr != nil {
		dbUp = false
	}
	d.rc = rc
	rolloutMetrics, rmErr := store.GatherRolloutMetrics(dbConn)
	if rmErr != nil {
		dbUp = false
	}
	d.rolloutMetrics = rolloutMetrics
	if tokens, err := store.ListOpenAPITokens(dbConn); err == nil {
		d.apiTokens = store.CountAPITokens(tokens, time.Now())
	} else {
		dbUp = false
	}

	// Error group metrics (derived from error_groups / error_occurrences).
	// Gathered here, before any emission, so a DB failure is reflected in
	// dsc_db_up and no partial metric family is written.
	d.errorGroupsByStatus = map[string]int{}
	d.errorGroupsNewByStatus = map[string]int{}
	// Always seed the "unknown" category so its sample (the generic / report
	// noise) is present even when no open group currently belongs to it; this
	// lets a Zabbix trigger subtract the noise without hitting an unsupported
	// item. The label value "unknown" mirrors DefaultErrorCategory.
	d.openGroupsByCategory = map[string]int{"unknown": 0}
	statuses := []string{store.ErrorGroupStatusOpen, store.ErrorGroupStatusKnown, store.ErrorGroupStatusResolved}
	for _, st := range statuses {
		if n, err := store.CountErrorGroups(dbConn, store.ErrorGroupFilter{Status: st}); err == nil {
			d.errorGroupsByStatus[st] = n
		} else {
			dbUp = false
		}
	}
	since := time.Now().UTC().Add(-24 * time.Hour)
	for _, st := range statuses {
		if n, err := store.CountErrorGroups(dbConn, store.ErrorGroupFilter{Status: st, Since: since}); err == nil {
			d.errorGroupsNewByStatus[st] = n
		} else {
			dbUp = false
		}
	}
	if groups, err := store.ListErrorGroups(dbConn, store.ErrorGroupFilter{Status: store.ErrorGroupStatusOpen}); err == nil {
		for _, g := range groups {
			cat := strings.TrimSpace(g.Category)
			if cat == "" {
				cat = "unknown"
			}
			d.openGroupsByCategory[cat]++
		}
	} else {
		dbUp = false
	}
	return d, dbUp
}

// writeBuildInfo emits the dsc_build_info metric family.
func writeBuildInfo(b *strings.Builder) {
	writeMetricHeader(b, "dsc_build_info", "DSC Pull Server build information.", "gauge")
	writeSample(b, "dsc_build_info", "version="+promEscape(buildinfo.Version), 1)
}

// writeDBMetrics emits the DB-backed metric families. It is only called when the
// database is reachable; the dsc_db_up=1 gauge is written first.
func writeDBMetrics(b *strings.Builder, d metricsData) {
	writeMetricHeader(b, "dsc_db_up", "Whether the database is reachable (1=reachable, 0=not).", "gauge")
	writeSample(b, "dsc_db_up", "", 1)

	writeMetricHeader(b, "dsc_nodes", "Number of active (non-deleted) nodes.", "gauge")
	writeSample(b, "dsc_nodes", "", float64(d.totalNodes))

	writeMetricHeader(b, "dsc_nodes_by_state", "Number of nodes by compliance state.", "gauge")
	for state, count := range d.states {
		label := "unknown"
		if strings.TrimSpace(state) != "" {
			label = state
		}
		writeSample(b, "dsc_nodes_by_state", "state="+promEscape(label), float64(count))
	}

	writeMetricHeader(b, "dsc_last_report_age_seconds", "Age of the stalest node's last report, in seconds.", "gauge")
	writeSample(b, "dsc_last_report_age_seconds", "", float64(d.stalestAge))

	writeMetricHeader(b, "dsc_nodes_reboot_pending", "Number of active nodes currently pending a reboot.", "gauge")
	writeSample(b, "dsc_nodes_reboot_pending", "", float64(d.rebootPending))
	writeMetricHeader(b, "dsc_nodes_reboot_loop", "Number of active nodes flagged in a reboot loop.", "gauge")
	writeSample(b, "dsc_nodes_reboot_loop", "", float64(d.rebootLoop))

	// Scheduler task metrics.
	writeMetricHeader(b, "dsc_scheduler_task_last_status", "Last status of each scheduled task.", "gauge")
	writeMetricHeader(b, "dsc_scheduler_task_last_run_timestamp_seconds", "Last run start of each scheduled task (Unix seconds).", "gauge")
	writeMetricHeader(b, "dsc_scheduler_task_next_run_timestamp_seconds", "Next scheduled run of each task (Unix seconds).", "gauge")
	for _, t := range d.tasks {
		writeSample(b, "dsc_scheduler_task_last_status",
			fmt.Sprintf("task=%s,status=%s", promEscape(t.TaskName), promEscape(t.LastStatus)), 1)
		if v, ok := parseDBTimestamp(t.LastRunAt); ok {
			writeSample(b, "dsc_scheduler_task_last_run_timestamp_seconds", "task="+promEscape(t.TaskName), float64(v))
		}
		if v, ok := parseDBTimestamp(t.NextRunAt); ok {
			writeSample(b, "dsc_scheduler_task_next_run_timestamp_seconds", "task="+promEscape(t.TaskName), float64(v))
		}
	}

	// Release check metrics.
	updateAvailable := 0
	if d.rc.UpdateAvailable {
		updateAvailable = 1
	}
	releaseOK := 0
	if d.rc.ReleaseCheckOK {
		releaseOK = 1
	}
	writeMetricHeader(b, "dsc_update_available", "Whether a newer release is available (1=yes).", "gauge")
	writeSample(b, "dsc_update_available", "", float64(updateAvailable))
	writeMetricHeader(b, "dsc_release_check_ok", "Whether the last release check succeeded (1=yes).", "gauge")
	writeSample(b, "dsc_release_check_ok", "", float64(releaseOK))

	// Progressive rollout metrics (deployment rings / gate).
	rolloutEnabled := 0
	if d.rolloutMetrics.Enabled {
		rolloutEnabled = 1
	}
	writeMetricHeader(b, "dsc_rollout_enabled", "Whether the global deploy-by-group master switch is on (1=yes).", "gauge")
	writeSample(b, "dsc_rollout_enabled", "", float64(rolloutEnabled))
	writeMetricHeader(b, "dsc_rollout_gates", "Number of deployment rings by gate state.", "gauge")
	gateStates := make([]string, 0, len(d.rolloutMetrics.GatesByState))
	for st := range d.rolloutMetrics.GatesByState {
		gateStates = append(gateStates, st)
	}
	sort.Strings(gateStates)
	for _, st := range gateStates {
		writeSample(b, "dsc_rollout_gates", "state="+promEscape(st), float64(d.rolloutMetrics.GatesByState[st]))
	}
	writeMetricHeader(b, "dsc_rollout_nodes_total", "Total active nodes across gated deployment rings.", "gauge")
	writeSample(b, "dsc_rollout_nodes_total", "", float64(d.rolloutMetrics.NodesTotal))
	writeMetricHeader(b, "dsc_rollout_nodes_validated", "Total nodes validated (applied and Success) across gated rings.", "gauge")
	writeSample(b, "dsc_rollout_nodes_validated", "", float64(d.rolloutMetrics.NodesValidated))

	// Error group metrics.
	writeMetricHeader(b, "dsc_error_groups", "Number of distinct error groups by status.", "gauge")
	for _, st := range []string{store.ErrorGroupStatusOpen, store.ErrorGroupStatusKnown, store.ErrorGroupStatusResolved} {
		writeSample(b, "dsc_error_groups", "status="+promEscape(st), float64(d.errorGroupsByStatus[st]))
	}

	writeMetricHeader(b, "dsc_error_groups_new_24h", "Number of error groups first seen in the last 24 hours, by status.", "gauge")
	for _, st := range []string{store.ErrorGroupStatusOpen, store.ErrorGroupStatusKnown, store.ErrorGroupStatusResolved} {
		writeSample(b, "dsc_error_groups_new_24h", "status="+promEscape(st), float64(d.errorGroupsNewByStatus[st]))
	}

	writeMetricHeader(b, "dsc_error_groups_by_category", "Number of open error groups by category.", "gauge")
	cats := make([]string, 0, len(d.openGroupsByCategory))
	for cat := range d.openGroupsByCategory {
		cats = append(cats, cat)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		writeSample(b, "dsc_error_groups_by_category", "category="+promEscape(cat), float64(d.openGroupsByCategory[cat]))
	}
}

// writePoolMetrics emits the database connection-pool metrics. These come from
// sql.DB.Stats() and are process-level (they do not require a successful query),
// so they are emitted whether or not the database is reachable. A saturated pool
// (idle = 0) or a growing wait counter is the classic "pulling too hard" signal
// to alert on.
func writePoolMetrics(b *strings.Builder, dbConn *sql.DB) {
	if dbConn == nil {
		return
	}
	st := dbConn.Stats()
	writeMetricHeader(b, "dsc_db_pool_open_connections", "Number of open database connections in the pool.", "gauge")
	writeSample(b, "dsc_db_pool_open_connections", "", float64(st.OpenConnections))
	writeMetricHeader(b, "dsc_db_pool_in_use", "Number of database connections currently in use.", "gauge")
	writeSample(b, "dsc_db_pool_in_use", "", float64(st.InUse))
	writeMetricHeader(b, "dsc_db_pool_idle", "Number of idle database connections in the pool.", "gauge")
	writeSample(b, "dsc_db_pool_idle", "", float64(st.Idle))
	writeMetricHeader(b, "dsc_db_pool_max_open", "Configured maximum number of open database connections.", "gauge")
	writeSample(b, "dsc_db_pool_max_open", "", float64(st.MaxOpenConnections))
	writeMetricHeader(b, "dsc_db_pool_wait_count_total", "Total number of times a connection had to wait for a free one.", "counter")
	writeSample(b, "dsc_db_pool_wait_count_total", "", float64(st.WaitCount))
	writeMetricHeader(b, "dsc_db_pool_wait_duration_seconds_total", "Total time spent waiting for a free database connection, in seconds.", "counter")
	writeSample(b, "dsc_db_pool_wait_duration_seconds_total", "", st.WaitDuration.Seconds())
}

// writeHTTPMetrics emits the HTTP response counters for every observed status
// code, always including 401, 403, 500 and 503 so alert rules have stable series.
func writeHTTPMetrics(b *strings.Builder) {
	writeMetricHeader(b, "dsc_http_responses_total", "Total HTTP responses by status code.", "counter")
	counts := monitor.StatusCounts()
	for _, code := range []int{
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusInternalServerError,
		http.StatusServiceUnavailable,
	} {
		if _, ok := counts[code]; !ok {
			counts[code] = 0
		}
	}
	codes := make([]int, 0, len(counts))
	for code := range counts {
		codes = append(codes, code)
	}
	sort.Ints(codes)
	for _, code := range codes {
		writeSample(b, "dsc_http_responses_total", fmt.Sprintf(`code="%d"`, code), float64(counts[code]))
	}
}

// writeAPITokenMetrics emits the numbers on the API tokens: never a label nor an owner.
func writeAPITokenMetrics(b *strings.Builder, c store.APITokenCounts) {
	for _, m := range []struct {
		name, help string
		value      int
	}{
		{"dsc_api_tokens_active", "API tokens that are neither expired nor revoked.", c.Active},
		{"dsc_api_tokens_expiring_soon", "Active API tokens that end within 30 days, or within a third of their lifetime when it is shorter.", c.ExpiringSoon},
		{"dsc_api_tokens_expiring_urgent", "Active API tokens that end within 7 days, or within a tenth of their lifetime when it is shorter.", c.ExpiringUrgent},
		{"dsc_api_tokens_expired_in_use", "Expired API tokens that were still presented in the last 24 hours.", c.ExpiredInUse},
		{"dsc_api_tokens_next_expiry_days", "Full days left of the first active API token to end, 0 without an active token.", c.NextExpiryDays},
	} {
		writeMetricHeader(b, m.name, m.help, "gauge")
		writeSample(b, m.name, "", float64(m.value))
	}
}

// writeAuthMetrics emits the auth_rejections_total counter, broken down by the
// rejection reason (item 7). Every reason is emitted (0 when never seen) so the
// metric is scrapeable and a Zabbix trigger can reference a stable label set.
func writeAuthMetrics(b *strings.Builder) {
	counts := auth.AuthRejectionCounts()
	reasons := []string{
		auth.AuthRejectMissing, auth.AuthRejectExpired, auth.AuthRejectInvalidSig,
		auth.AuthRejectInactiveUser, auth.AuthRejectSamlRevoked, auth.AuthRejectMaxExceeded,
		auth.AuthRejectAPIClient, auth.AuthRejectCrossOrigin,
		auth.AuthRejectInvalidAPIToken, auth.AuthRejectSessionEnded, auth.AuthRejectUnavailable,
		auth.AuthRejectPasswordChange, auth.AuthRejectExpiredAPIToken,
	}
	writeMetricHeader(b, "auth_rejections_total", "Total authentication rejections by reason.", "counter")
	for _, r := range reasons {
		writeSample(b, "auth_rejections_total", "reason="+promEscape(r), float64(counts[r]))
	}
}

// writeTLSMetrics emits the web TLS certificate expiry metrics, when a
// certificate is configured.
func writeTLSMetrics(b *strings.Builder) {
	if cert, err := loadWebTLSCertificate(); err == nil && cert != nil {
		notAfter := cert.NotAfter
		writeMetricHeader(b, "dsc_tls_cert_expiry_seconds", "Seconds until the web TLS certificate expires.", "gauge")
		writeSample(b, "dsc_tls_cert_expiry_seconds", "", time.Until(notAfter).Seconds())
		writeMetricHeader(b, "dsc_tls_cert_not_after_timestamp_seconds", "NotAfter timestamp of the web TLS certificate (Unix seconds).", "gauge")
		writeSample(b, "dsc_tls_cert_not_after_timestamp_seconds", "", float64(notAfter.Unix()))
	}
}

// writeSAMLMetrics emits the state of the SAML sign-in and of its certificates. Every
// line is always there, with 0 when there is nothing: an "active" line tells a missing
// certificate from one that ends today.
func writeSAMLMetrics(b *strings.Builder) {
	var cfg config.SAMLConfig
	if config.Current != nil {
		cfg = config.Current.SAML
	}
	status := auth.CurrentSamlMetadataStatus(cfg)
	idpDays, idpActive := status.IdPDaysRemaining()
	flag := func(v bool) float64 {
		if v {
			return 1
		}
		return 0
	}
	for _, m := range []struct {
		name, help string
		value      float64
	}{
		{"dsc_saml_enabled", "Whether SAML is enabled in the configuration (1=yes).", flag(cfg.Enabled)},
		{"dsc_saml_signin_open", "Whether SAML sign-in is open (1=yes). 0 with SAML enabled: no valid metadata of the IdP, or no usable certificate of this server.", flag(status.Active)},
		{"dsc_saml_metadata_age_hours", "Full hours since the download of the IdP metadata in use, 0 for a file or without metadata.", float64(status.MetadataAgeHours())},
		{"dsc_saml_idp_certificate_active", "Whether a signing certificate of the IdP is in use (1=yes).", flag(idpActive)},
		{"dsc_saml_idp_certificate_days_remaining", "Full days left of the signing certificate of the IdP that ends last, negative after its end, 0 without one.", float64(idpDays)},
		{"dsc_saml_sp_certificate_configured", "Whether a SAML certificate of this server is set in the configuration (1=yes).", flag(status.SPCertificate.Configured)},
		{"dsc_saml_sp_certificate_active", "Whether a SAML certificate of this server is in use (1=yes).", flag(status.SPCertificate.Active)},
		{"dsc_saml_sp_certificate_days_remaining", "Full days left of the SAML certificate of this server, negative after its end, 0 without one.", float64(status.SPCertificate.DaysRemaining)},
	} {
		writeMetricHeader(b, m.name, m.help, "gauge")
		writeSample(b, m.name, "", m.value)
	}
}

// renderMetrics writes the Prometheus text exposition for the process.
func renderMetrics(w http.ResponseWriter, dbConn *sql.DB) {
	var b strings.Builder
	data, dbUp := gatherMetricsData(dbConn)

	// Build info.
	writeBuildInfo(&b)

	if dbUp {
		writeDBMetrics(&b, data)
		writeAPITokenMetrics(&b, data.apiTokens)
	} else {
		// Database is unreachable: report it and skip the DB-derived gauges.
		writeMetricHeader(&b, "dsc_db_up", "Whether the database is reachable (1=reachable, 0=not).", "gauge")
		writeSample(&b, "dsc_db_up", "", 0)
	}

	// Database connection-pool metrics.
	writePoolMetrics(&b, dbConn)

	// HTTP response counters (401/403 are the security-relevant ones).
	writeHTTPMetrics(&b)

	// Authentication rejection counters by reason.
	writeAuthMetrics(&b)

	// TLS certificate expiry (web server certificate).
	writeTLSMetrics(&b)

	// SAML sign-in and its certificates.
	writeSAMLMetrics(&b)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

// writeMetricHeader emits the # HELP and # TYPE lines for a metric family.
func writeMetricHeader(b *strings.Builder, name, help, typ string) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s %s\n", name, typ)
}

// writeSample emits one labelled sample for a metric family.
func writeSample(b *strings.Builder, name, labels string, value float64) {
	b.WriteString(name)
	if labels != "" {
		b.WriteByte('{')
		b.WriteString(labels)
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	b.WriteString(strconv.FormatFloat(value, 'f', -1, 64))
	b.WriteByte('\n')
}

// promEscape escapes a label value and wraps it in double quotes, following the
// Prometheus text exposition escaping rules (backslash, double quote, newline).
func promEscape(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// parseDBTimestamp converts a "2006-01-02 15:04:05" timestamp (as returned by
// ListSchedulerTasks) into Unix seconds.
func parseDBTimestamp(s *string) (int64, bool) {
	if s == nil {
		return 0, false
	}
	t, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(*s))
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

// loadWebTLSCertificate parses the configured web server certificate file and
// returns the leaf certificate, or (nil, nil) when no certificate is configured.
func loadWebTLSCertificate() (*x509.Certificate, error) {
	if config.Current == nil {
		return nil, nil
	}
	certFile := strings.TrimSpace(config.Current.WebUI.CertFile)
	if certFile == "" {
		return nil, nil
	}
	data, err := os.ReadFile(resolveCertPath(certFile))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in certificate file %q", certFile)
	}
	return x509.ParseCertificate(block.Bytes)
}

// resolveCertPath resolves a possibly-relative certificate path against the
// executable directory, mirroring the server's own cert/key resolution.
func resolveCertPath(certFile string) string {
	if filepath.IsAbs(certFile) {
		return certFile
	}
	if exe, err := utils.ExePath(); err == nil {
		return filepath.Join(filepath.Dir(exe), certFile)
	}
	return certFile
}
