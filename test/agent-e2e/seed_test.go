// Package agent_e2e holds end-to-end tests that mount the real server handlers
// in memory (SQLite) and exercise the real agent engine + dscpm client against
// them, using a fake Scripter whose Apply/Report carry the real LCM MetaData
// StatusData fixture (R4). This package (and only this one) may import both agent
// and server packages.
package agent_e2e

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/engine"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/modules"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
	sconfig "github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/routes"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

// e2eSrv bundles the running server, its DB and the request-counting/tamper
// wrapper.
type e2eSrv struct {
	srv *httptest.Server
	db  *sql.DB
	rec *recordingHandler
}

// startServerWrapped mounts the real DSC routes against a migrated in-memory
// SQLite DB, wrapped by a recordingHandler that counts requests per method+path
// and can tamper with ConfigurationContent responses (simulated MITM).
func startServerWrapped(t *testing.T) *e2eSrv {
	t.Helper()
	db := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, db, false) // no client-cert validation for the test
	sconfig.Current.Database.Driver = "sqlite"
	sconfig.Current.DSCPullServer.RegistrationKey = e2eRegKey

	mux := http.NewServeMux()
	routes.RegisterDSCRoutes(mux, db)
	rec := newRecordingHandler(mux)
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	return &e2eSrv{srv: srv, db: db, rec: rec}
}

// --- tamper / counting middleware (not present in the server) ---

type recordingHandler struct {
	next             http.Handler
	mu               sync.Mutex
	counts           map[string]int
	checksumOverride map[string]string // path substring -> bad Checksum header value
	mutateBody       map[string]bool   // path substring -> flip one body byte
	configCalls      int32
	failCode         int // when set, ConfigurationContent answers this code and failBody
	failBody         string
}

// failConfig makes the server refuse, or fail, every configuration download.
func (h *recordingHandler) failConfig(code int, body string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failCode, h.failBody = code, body
}

func newRecordingHandler(next http.Handler) *recordingHandler {
	return &recordingHandler{next: next, counts: map[string]int{}, checksumOverride: map[string]string{}, mutateBody: map[string]bool{}}
}

func (h *recordingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.counts[r.Method+" "+r.URL.Path]++
	h.mu.Unlock()
	if strings.Contains(r.URL.Path, "ConfigurationContent") {
		atomic.AddInt32(&h.configCalls, 1)
		if h.failCode != 0 {
			http.Error(w, h.failBody, h.failCode)
			return
		}
	}
	if bad, ok := h.checksumOverrideFor(r.URL.Path); ok {
		w = &headerOverrideWriter{ResponseWriter: w, header: "Checksum", value: bad}
	}
	if h.mutateBodyFor(r.URL.Path) {
		w = &bodyMutatorWriter{ResponseWriter: w}
	}
	h.next.ServeHTTP(w, r)
}

func (h *recordingHandler) checksumOverrideFor(path string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, bad := range h.checksumOverride {
		if strings.Contains(path, "Configurations(ConfigurationName='"+name+"')") {
			return bad, true
		}
	}
	return "", false
}

func (h *recordingHandler) mutateBodyFor(path string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for name := range h.mutateBody {
		if strings.Contains(path, "Configurations(ConfigurationName='"+name+"')") {
			return true
		}
	}
	return false
}

// countFor returns the number of requests whose method+path contains substr.
func (h *recordingHandler) countFor(substr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for k, c := range h.counts {
		if strings.Contains(k, substr) {
			n += c
		}
	}
	return n
}

func (h *recordingHandler) configContentCalls() int { return int(atomic.LoadInt32(&h.configCalls)) }

func (h *recordingHandler) tamperChecksum(configName, bad string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.checksumOverride[configName] = bad
}

func (h *recordingHandler) tamperBody(configName string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.mutateBody[configName] = true
}

// headerOverrideWriter overrides one response header on WriteHeader.
type headerOverrideWriter struct {
	http.ResponseWriter
	header, value string
}

func (w *headerOverrideWriter) WriteHeader(code int) {
	w.ResponseWriter.Header().Set(w.header, w.value)
	w.ResponseWriter.WriteHeader(code)
}

// bodyMutatorWriter flips the first byte of the first write so the body no longer
// matches its (correct) checksum, simulating a tampered MOF body.
type bodyMutatorWriter struct {
	http.ResponseWriter
	mutated bool
}

func (w *bodyMutatorWriter) Write(b []byte) (int, error) {
	if !w.mutated {
		b = append([]byte(nil), b...)
		if len(b) > 0 {
			b[0] ^= 0xFF
		}
		w.mutated = true
	}
	return w.ResponseWriter.Write(b)
}

// --- fake Scripter (real engine, fake apply/test/report) ---

type fakeScripter struct {
	applied     bool
	applyCount  int
	lastRunDir  string
	drift       bool
	metaEntries []string
	runStatus   string
}

func (f *fakeScripter) Apply(ctx context.Context, runDir string) (engine.ApplyResult, error) {
	f.applied = true
	f.applyCount++
	f.lastRunDir = runDir
	return engine.ApplyResult{Status: "Success", StatusData: f.lastEntry()}, nil
}

func (f *fakeScripter) TestState(ctx context.Context) (engine.TestResult, error) {
	return engine.TestResult{InDesiredState: !f.drift}, nil
}

func (f *fakeScripter) Report(ctx context.Context) (engine.RunStatus, error) {
	status := f.runStatus
	if status == "" {
		status = "Success"
	}
	return engine.RunStatus{Status: status, StatusData: f.lastEntry()}, nil
}

// lastEntry is the entry of the most recent apply: DSC keeps one last run.
func (f *fakeScripter) lastEntry() []string {
	if f.applyCount == 0 {
		return nil
	}
	i := f.applyCount - 1
	if i >= len(f.metaEntries) {
		i = len(f.metaEntries) - 1
	}
	return f.metaEntries[i : i+1]
}

// --- seeding + MetaData fixture ---

// mustExecDB runs one SQL statement against the migrated DB and fails on error.
func mustExecDB(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("exec %q: %v", q, err)
	}
}

// seedAgent inserts an agents row that is (optionally) bound to configName.
// certificate_notafter is populated so the server's best-effort rotation
// decision does not log a NULL-scan error.
func seedAgent(t *testing.T, db *sql.DB, agentID, nodeName, state, configName string) {
	t.Helper()
	mustExecDB(t, db, `INSERT INTO agents (agent_id, node_name, state, certificate_notafter) VALUES (?, ?, ?, ?)`, agentID, nodeName, state, "2099-01-01T00:00:00Z")
	if configName != "" {
		linkConfig(t, db, agentID, configName)
	}
}

func linkConfig(t *testing.T, db *sql.DB, agentID, configName string) {
	t.Helper()
	mustExecDB(t, db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, configName)
}

// seedConfig inserts a configuration_model row and returns the lowercase hex
// SHA-256 of the MOF.
func seedConfig(t *testing.T, db *sql.DB, name string, mof []byte) string {
	t.Helper()
	mustExecDB(t, db, `INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES (?, 'e2e', ?)`, name, mof)
	sum := sha256.Sum256(mof)
	return hex.EncodeToString(sum[:])
}

func seedModule(t *testing.T, db *sql.DB, name, version, checksum string, zip []byte) {
	t.Helper()
	mustExecDB(t, db, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES (?, ?, ?, ?)`, name, version, checksum, zip)
}

// metaDataEntry builds the StatusData JSON blob the DSC LCM produces for a
// MOF-bearing status entry. sendreport.go reads the top-level "MetaData" key to
// set mofApplied, and store.ReportChecksum reads "CurrentChecksum".
func metaDataEntry(configName, checksum string) string {
	m := map[string]any{
		// On a node MetaData is a string (Author, Name, Version...), not an object.
		"MetaData":                   "Author: e2e; Name: " + configName + ";",
		"CurrentChecksum":            checksum,
		"ResourcesInDesiredState":    []any{},
		"ResourcesNotInDesiredState": []any{},
		"RebootRequested":            "False",
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// setMaintenance puts the agent into maintenance (frozen).
func setMaintenance(t *testing.T, db *sql.DB, agentID string) {
	t.Helper()
	mustExecDB(t, db, `UPDATE agents SET maintenance = 1 WHERE agent_id = ?`, agentID)
}

// disableQuarantine turns off the quarantine master switch (the migration
// default quarantines a tagless node).
func disableQuarantine(t *testing.T, db *sql.DB) {
	t.Helper()
	mustExecDB(t, db, `UPDATE dsc_settings SET quarantine_enabled = 0 WHERE id = 1`)
}

// setQuarantineOn enables quarantine and quarantines a tagless node.
func setQuarantineOn(t *testing.T, db *sql.DB, agentID string) {
	t.Helper()
	mustExecDB(t, db, `UPDATE dsc_settings SET quarantine_enabled = 1 WHERE id = 1`)
	// Tagless node => quarantined flag set.
	mustExecDB(t, db, `UPDATE agents SET quarantined = 1, effective_group_id = NULL WHERE agent_id = ?`, agentID)
}

// enableRollout turns on the group-deployment master switch.
func enableRollout(t *testing.T, db *sql.DB) {
	t.Helper()
	mustExecDB(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`)
}

// seedClosedGate binds the agent to a deployment ring whose gate is closed, so
// PullGateDecision blocks the node (frozen like maintenance). It mirrors the
// server's rollout test helpers (rollout_test.go) with direct SQL.
func seedClosedGate(t *testing.T, db *sql.DB, agentID string) {
	t.Helper()
	enableRollout(t, db)
	mustExecDB(t, db, `INSERT INTO deployment_groups (id, name, position, gate_enabled) VALUES (1, 'A', 1, 1)`)
	mustExecDB(t, db, `INSERT INTO agent_group_assignments (agent_id, group_id) VALUES (?, 1)`, agentID)
	mustExecDB(t, db, `UPDATE agents SET effective_group_id = 1 WHERE agent_id = ?`, agentID)
	mustExecDB(t, db, `INSERT INTO group_gate (group_id, state) VALUES (1, 'closed')`)
}

// --- engine builder (real dscpm client, real state store, fake Scripter) ---

// newE2EEngine builds the real engine (real dscpm client, real state store, fake
// Scripter) against the mounted server. It returns the engine, the fake scripter,
// the state store, the work layout and the module install root.
func newE2EEngine(t *testing.T, srv *e2eSrv, allowModuleOverwrite bool) (*engine.Engine, *fakeScripter, *state.Store, *paths.Layout, string) {
	t.Helper()
	client := newAgentClient(t, srv.srv)
	work, err := paths.New(filepath.Join(t.TempDir(), "work"), "localhost")
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	stStore := state.NewStore(filepath.Join(t.TempDir(), "state.json"))
	st, err := stStore.Load()
	if err != nil {
		t.Fatalf("state.NewStore.Load: %v", err)
	}
	st.Enrolled = true
	st.AgentID = e2eAgentID
	if err := stStore.Save(st); err != nil {
		t.Fatalf("save state: %v", err)
	}

	cfg := config.Default()
	fs := &fakeScripter{}
	modRoot := filepath.Join(t.TempDir(), "modules")
	mods := modules.NewInstaller(modRoot, allowModuleOverwrite)
	eng := engine.New(e2eAgentID, cfg, work, engine.NewPuller(client), fs, mods, stStore, logx.New(io.Discard, logx.LevelError, nil))
	eng.Now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	eng.NewJobID = func() string { return e2eJobID }
	eng.AgentVers = "e2e"
	client.SetSpaceCheck(eng.CheckSpace)
	return eng, fs, stStore, work, modRoot
}
