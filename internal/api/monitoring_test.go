package api

import (
	"bytes"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/monitor"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"

	_ "modernc.org/sqlite"

	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// setupMonitoringDB creates an in-memory SQLite DB with the tables used by the
// /health and /metrics endpoints (agents, scheduler_tasks, dsc_infra_info) and
// inserts an infrastructure row.
func setupMonitoringDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	if _, err := database.Exec(`CREATE TABLE agents (
		agent_id TEXT PRIMARY KEY,
		internal_dsc_id TEXT,
		node_name TEXT,
		state TEXT,
		last_communication TIMESTAMP,
		deleted_at TIMESTAMP NULL,
		deleted_by TEXT NULL,
		reboot_pending INTEGER DEFAULT 0,
		reboot_pending_since TIMESTAMP NULL,
		reboot_requested_by TEXT NULL,
		reboot_loop INTEGER DEFAULT 0,
		reboot_request_count INTEGER DEFAULT 0
	)`); err != nil {
		t.Fatalf("create agents: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE scheduler_tasks (
		task_name TEXT PRIMARY KEY,
		display_name TEXT NOT NULL,
		next_run_at TIMESTAMP NULL,
		last_run_at TIMESTAMP NULL,
		last_status TEXT NOT NULL DEFAULT 'idle',
		last_message TEXT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatalf("create scheduler_tasks: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE dsc_infra_info (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		latest_release TEXT,
		latest_release_url TEXT,
		update_available INTEGER DEFAULT 0,
		release_check_ok INTEGER DEFAULT 0,
		release_checked_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create dsc_infra_info: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO dsc_infra_info (id, latest_release, update_available, release_check_ok) VALUES (1, '1.8.0', 1, 1)`); err != nil {
		t.Fatalf("seed dsc_infra_info: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE error_groups (
		fingerprint TEXT PRIMARY KEY,
		category TEXT,
		resource_type TEXT,
		sample_message TEXT,
		first_seen TIMESTAMP,
		last_seen TIMESTAMP,
		first_config_version TEXT,
		status TEXT DEFAULT 'open',
		status_changed_by TEXT,
		status_changed_at TIMESTAMP,
		note TEXT,
		last_alerted_at TIMESTAMP,
		archived INTEGER DEFAULT 0
	)`); err != nil {
		t.Fatalf("create error_groups: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE error_occurrences (
		fingerprint TEXT,
		node_id TEXT,
		first_seen TIMESTAMP,
		last_seen TIMESTAMP,
		count INTEGER DEFAULT 1,
		last_report_id INTEGER,
		PRIMARY KEY (fingerprint, node_id)
	)`); err != nil {
		t.Fatalf("create error_occurrences: %v", err)
	}
	return database
}

func setMetricsToken(t *testing.T, token string) {
	t.Helper()
	config.Current = &config.AppConfig{WebUI: config.HTTPConfig{MetricsToken: token}}
	t.Cleanup(func() { config.Current = nil })
}

func TestHealthHandler(t *testing.T) {
	database := setupMonitoringDB(t)
	h := HealthHandler(database)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type = %q, want application/json", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{`"status":"ok"`, `"version":"dev"`, `"reachable":true`, `"alive":true`, `"running_tasks":0`} {
		if !strings.Contains(body, want) {
			t.Fatalf("body = %q, missing %q", body, want)
		}
	}
}

// The code follows the status: a load balancer only reads the code (#79).
func TestHealthHandler_DBUnreachable(t *testing.T) {
	database := setupMonitoringDB(t)
	// Close the DB so the query fails -> degraded / not alive.
	database.Close()

	rec := httptest.NewRecorder()
	HealthHandler(database)(rec, httptest.NewRequest(http.MethodGet, "/health", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`"status":"degraded"`, `"reachable":false`, `"error":"database unreachable"`, `"alive":false`} {
		if !strings.Contains(body, want) {
			t.Errorf("body = %q, missing %q", body, want)
		}
	}
	// Anyone can read this answer: the error of the database stays in the log.
	if strings.Contains(body, "sql:") {
		t.Errorf("body = %q, with the error of the database", body)
	}
}

// A database that hangs must not leave the probe without an answer. Here, the only connection
// of the pool is taken.
func TestHealthHandler_DBHangs(t *testing.T) {
	database := setupMonitoringDB(t)
	database.SetMaxOpenConns(1)
	conn, err := database.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		HealthHandler(database)(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	}()
	select {
	case <-done:
	case <-time.After(4 * healthTimeout):
		t.Fatal("/health still waits for the database")
	}
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"status":"degraded"`) {
		t.Errorf("answer = %d %s, want 503 and degraded", rec.Code, rec.Body.String())
	}
}

// The detail of the error is in the log, and a series of probes does not fill it.
func TestHealthHandler_LogsTheErrorOnce(t *testing.T) {
	var log bytes.Buffer
	previous := logs.CurrentSlog()
	logs.SetSlog(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { logs.SetSlog(previous) })
	lastHealthErrorLog.Store(0)

	database := setupMonitoringDB(t)
	database.Close()
	for range 3 {
		HealthHandler(database)(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/health", nil))
	}
	if n := strings.Count(log.String(), "sql: database is closed"); n != 1 {
		t.Errorf("the error is %d times in the log, want 1:\n%s", n, log.String())
	}
}

func TestHealthHandler_ShuttingDown(t *testing.T) {
	shuttingDown = func() bool { return true }
	t.Cleanup(func() { shuttingDown = monitor.ShuttingDown })

	rec := httptest.NewRecorder()
	HealthHandler(setupMonitoringDB(t))(rec, httptest.NewRequest(http.MethodGet, "/health", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`"status":"unavailable"`, `"reachable":true`, `"alive":false`} {
		if !strings.Contains(body, want) {
			t.Errorf("body = %q, missing %q", body, want)
		}
	}
}

// Without 503 in its codes, the item of the template would be "not supported" when the
// database is down, and its trigger would stay silent.
func TestZabbixTemplate_HealthItemAccepts503(t *testing.T) {
	data, err := os.ReadFile("../../contrib/zabbix/zabbix_template.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, item, found := strings.Cut(string(data), "key: dsc.console.health\n")
	if !found {
		t.Fatal("the item dsc.console.health is not in the template")
	}
	item, _, _ = strings.Cut(item, "- uuid:")
	if !strings.Contains(item, "status_codes: '200,503'") {
		t.Errorf("the item dsc.console.health does not accept the codes 200 and 503:\n%s", item)
	}
}

func TestMetricsHandler_Unauthenticated(t *testing.T) {
	database := setupMonitoringDB(t)
	// No credentials and no metrics_token configured -> 401. The endpoint now
	// requires either web_ui.metrics_token or a valid user API token.
	setMetricsToken(t, "")

	h := MetricsHandler(database)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (unauthorized)", rec.Code)
	}
}

func TestMetricsHandler_UserAPIToken(t *testing.T) {
	database := setupMonitoringDB(t)
	// Table required to validate a user API token (see CheckAPIToken).
	testutil.MustExec(t, database, `CREATE TABLE user_api_tokens (
		user_id INTEGER NOT NULL,
		token_sha256 TEXT NULL,
		label TEXT,
		is_active INTEGER DEFAULT 1,
		created_at TEXT,
		revoked_at TEXT NULL
	)`)
	// A deactivated user must be denied even with a valid token (GHSA-5x62),
	// so the token's owning user must exist and be active.
	testutil.MustExec(t, database, `CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		email TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		is_active BOOLEAN DEFAULT 1,
		role TEXT DEFAULT 'user')`)
	testutil.MustExec(t, database, `INSERT INTO users (id, email, password_hash, is_active, role) VALUES (1, 'zabbix@user.local', 'x', 1, 'user')`)
	plain := "zabbix-api-token"
	// AppConfig with driver "" (sqlite) so StoreAPIToken uses the sqlite branch.
	setMetricsToken(t, "")
	if err := store.StoreAPIToken(database, 1, plain, "zabbix"); err != nil {
		t.Fatalf("store api token: %v", err)
	}

	h := MetricsHandler(database)

	// Valid user API token => 200, even without web_ui.metrics_token.
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Token "+plain)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("user api token (no metrics token) status = %d, want 200", rec.Code)
	}

	// The user API token also works when web_ui.metrics_token is set.
	setMetricsToken(t, "super-secret")
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Token "+plain)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("user api token (metrics token set) status = %d, want 200", rec.Code)
	}

	// Invalid user API token => 401.
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Token wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong api token status = %d, want 401", rec.Code)
	}
}

// TestMetricsHandler_InactiveUserAPITokenDenied: a deactivated account must be
// denied /metrics even while it holds a still-valid user API token (GHSA-5x62).
func TestMetricsHandler_InactiveUserAPITokenDenied(t *testing.T) {
	database := setupMonitoringDB(t)
	testutil.MustExec(t, database, `CREATE TABLE user_api_tokens (
		user_id INTEGER NOT NULL,
		token_sha256 TEXT NULL,
		label TEXT,
		is_active INTEGER DEFAULT 1,
		created_at TEXT,
		revoked_at TEXT NULL
	)`)
	testutil.MustExec(t, database, `CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		email TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		is_active BOOLEAN DEFAULT 1,
		role TEXT DEFAULT 'user')`)
	// Token owner exists but is deactivated (is_active = 0).
	testutil.MustExec(t, database, `INSERT INTO users (id, email, password_hash, is_active, role) VALUES (1, 'dead@user.local', 'x', 0, 'user')`)
	setMetricsToken(t, "")
	plain := "inactive-api-token"
	if err := store.StoreAPIToken(database, 1, plain, "zabbix"); err != nil {
		t.Fatalf("store api token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Token "+plain)
	rec := httptest.NewRecorder()
	MetricsHandler(database).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("inactive user api token status = %d, want 401", rec.Code)
	}
}

func TestMetricsHandler_TokenRequired(t *testing.T) {
	database := setupMonitoringDB(t)
	setMetricsToken(t, "super-secret")

	h := MetricsHandler(database)

	// Missing token -> 401.
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}

	// Wrong token -> 401.
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}

	// Correct token via the Authorization header -> 200.
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer super-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer token status = %d, want 200", rec.Code)
	}

	// The ?token=<token> query form is no longer accepted: it would leak the
	// credential into access and proxy logs (T8 hardening). It must be rejected.
	req = httptest.NewRequest(http.MethodGet, "/metrics?token=super-secret", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("query token status = %d, want 401 (query form no longer accepted)", rec.Code)
	}
}

func TestMetricsHandler_Renders(t *testing.T) {
	database := setupMonitoringDB(t)
	// Two active nodes (one OK, one NULL->unknown) and one deleted node (ignored).
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state, last_communication) VALUES ('a1', 'node-a', 'OK', '2026-01-01 00:00:00')`)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state, last_communication) VALUES ('a3', 'node-c', NULL, '2026-01-02 00:00:00')`)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, state, last_communication, deleted_at) VALUES ('a2', 'node-b', 'Success', '2026-01-02 00:00:00', '2026-01-03 00:00:00')`)
	testutil.MustExec(t, database, `INSERT INTO scheduler_tasks (task_name, display_name, last_status, next_run_at, last_run_at) VALUES ('report_cleanup', 'Report cleanup', 'idle', '2026-01-01 00:00:05', '2026-01-01 00:00:00')`)
	testutil.MustExec(t, database, `INSERT INTO scheduler_tasks (task_name, display_name, last_status) VALUES ('release_check', 'Release check', 'success')`)
	// Error groups: two open (one per category), one known, one resolved.
	testutil.MustExec(t, database, `INSERT INTO error_groups (fingerprint, category, resource_type, sample_message, first_seen, last_seen, status) VALUES ('eg-open-1', 'access_denied', 'MSFT_x', 'Access denied', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'open')`)
	testutil.MustExec(t, database, `INSERT INTO error_groups (fingerprint, category, resource_type, sample_message, first_seen, last_seen, status) VALUES ('eg-open-2', 'timeout_network', 'MSFT_y', 'timed out', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'open')`)
	testutil.MustExec(t, database, `INSERT INTO error_groups (fingerprint, category, resource_type, sample_message, first_seen, last_seen, status) VALUES ('eg-known', 'access_denied', 'MSFT_x', 'denied', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'known')`)
	testutil.MustExec(t, database, `INSERT INTO error_groups (fingerprint, category, resource_type, sample_message, first_seen, last_seen, status) VALUES ('eg-resolved', 'other', 'MSFT_z', 'other', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'resolved')`)

	setMetricsToken(t, "super-secret")

	h := MetricsHandler(database)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer super-secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("content-type = %q, want text/plain", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`dsc_build_info{version="dev"} 1`,
		`dsc_db_up 1`,
		`dsc_nodes 2`, // only non-deleted nodes
		`dsc_nodes_by_state{state="OK"} 1`,
		`dsc_nodes_by_state{state="unknown"} 1`,
		`dsc_last_report_age_seconds `, // value present, not asserted exactly
		`dsc_scheduler_task_last_status{task="report_cleanup",status="idle"} 1`,
		`dsc_scheduler_task_last_status{task="release_check",status="success"} 1`,
		`dsc_scheduler_task_last_run_timestamp_seconds{task="report_cleanup"} `,
		`dsc_scheduler_task_next_run_timestamp_seconds{task="report_cleanup"} `,
		`dsc_db_pool_open_connections `,
		`dsc_db_pool_in_use `,
		`dsc_db_pool_idle `,
		`dsc_db_pool_max_open `,
		`dsc_db_pool_wait_count_total `,
		`dsc_db_pool_wait_duration_seconds_total `,
		`dsc_http_responses_total{code="401"} `,
		`dsc_http_responses_total{code="403"} `,
		`dsc_http_responses_total{code="500"} `,
		`dsc_http_responses_total{code="503"} `,
		// Without SAML every line is there, with 0: Zabbix always gets a number.
		"\ndsc_saml_enabled 0\n",
		"\ndsc_saml_signin_open 0\n",
		"\ndsc_saml_idp_certificate_active 0\n",
		"\ndsc_saml_idp_certificate_days_remaining 0\n",
		"\ndsc_saml_metadata_age_hours 0\n",
		"\ndsc_saml_sp_certificate_configured 0\n",
		"\ndsc_saml_sp_certificate_active 0\n",
		"\ndsc_saml_sp_certificate_days_remaining 0\n",
		`dsc_update_available 1`,
		`dsc_release_check_ok 1`,
		`dsc_error_groups{status="open"} 2`,
		`dsc_error_groups{status="known"} 1`,
		`dsc_error_groups{status="resolved"} 1`,
		`dsc_error_groups_new_24h{status="open"} 0`, // fixed 2026-01-01 timestamps, not within 24h
		`dsc_error_groups_by_category{category="access_denied"} 1`,
		`dsc_error_groups_by_category{category="timeout_network"} 1`,
		`dsc_error_groups_by_category{category="unknown"} 0`, // seeded, no open unknown group
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %q\n---\n%s", want, body)
		}
	}
}

func TestMetricsHandler_DBUnreachable(t *testing.T) {
	database := setupMonitoringDB(t)
	setMetricsToken(t, "super-secret")
	database.Close() // simulate a DB outage

	h := MetricsHandler(database)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer super-secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	// The DB-up gauge is reported exactly once (value 0); build info is still
	// emitted and DB-derived gauges are skipped.
	if !strings.Contains(body, `dsc_db_up 0`) {
		t.Fatalf("body missing dsc_db_up 0\n%s", body)
	}
	if strings.Count(body, "dsc_db_up 0") != 1 {
		t.Fatalf("dsc_db_up 0 should be emitted exactly once\n%s", body)
	}
	if strings.Contains(body, `dsc_db_up 1`) {
		t.Fatalf("body should not contain dsc_db_up 1\n%s", body)
	}
	if !strings.Contains(body, `dsc_build_info{version="dev"} 1`) {
		t.Fatalf("body missing dsc_build_info\n%s", body)
	}
	// DB-derived gauges are skipped when the DB is down.
	if strings.Contains(body, "dsc_nodes ") {
		t.Fatalf("body should not contain dsc_nodes when DB is down\n%s", body)
	}
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}
