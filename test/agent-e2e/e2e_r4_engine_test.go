package agent_e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/paths"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// TestE2EFirstPullAppliesAndServerRecordsIt: a node bound to one configuration
// pulls it once on the first cycle, the agent applies it, records the checksum in
// state and the server marks the report as applied.
func TestE2EFirstPullAppliesAndServerRecordsIt(t *testing.T) {
	srv := startServerWrapped(t)
	mof := []byte("// mof app")
	expected := seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)

	eng, fs, stStore, _, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", expected)}

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := srv.rec.configContentCalls(); got != 1 {
		t.Fatalf("ConfigurationContent calls = %d, want 1", got)
	}
	if !fs.applied {
		t.Fatalf("apply was not called")
	}
	st, err := stStore.Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.Configs["app"].Checksum != expected {
		t.Fatalf("state checksum = %q, want %q", st.Configs["app"].Checksum, expected)
	}
	var agState string
	if err := srv.db.QueryRow(`SELECT state FROM agents WHERE agent_id = ?`, e2eAgentID).Scan(&agState); err != nil {
		t.Fatalf("query agent state: %v", err)
	}
	if agState != "Success" {
		t.Fatalf("agent state = %q, want Success (the server must mark the report applied)", agState)
	}
}

// TestE2ESecondPullDownloadsNothing: after the first cycle the agent reports the
// checksum, the server answers OK and no new ConfigurationContent happens.
func TestE2ESecondPullDownloadsNothing(t *testing.T) {
	srv := startServerWrapped(t)
	mof := []byte("// mof app")
	expected := seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)

	eng, fs, stStore, _, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", expected)}
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	first := srv.rec.configContentCalls()

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if got := srv.rec.configContentCalls(); got != first {
		t.Fatalf("second cycle downloaded again: %d -> %d ConfigurationContent calls", first, got)
	}
	if fs.applyCount != 1 {
		t.Fatalf("apply called %d times, want 1 (nothing to apply on the second cycle)", fs.applyCount)
	}
	st, _ := stStore.Load()
	if st.Configs["app"].Checksum != expected {
		t.Fatalf("state checksum changed: %q", st.Configs["app"].Checksum)
	}
}

// TestE2EServerUpdatesMOF: when the server serves a new MOF (new checksum) the
// agent downloads it once and records the new checksum.
func TestE2EServerUpdatesMOF(t *testing.T) {
	srv := startServerWrapped(t)
	mofA := []byte("// mof v1")
	seedConfig(t, srv.db, "app", mofA)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)

	eng, fs, stStore, _, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", hashOf(mofA))}
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	first := srv.rec.configContentCalls()

	mofB := []byte("// mof v2")
	expectedB := hashOf(mofB)
	mustExecDB(t, srv.db, `UPDATE configuration_model SET mof_file = ?, mof_sha256 = '' WHERE name = 'app'`, mofB)
	fs.metaEntries = []string{metaDataEntry("app", expectedB)}

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if got := srv.rec.configContentCalls(); got != first+1 {
		t.Fatalf("expected one new download, got %d -> %d", first, got)
	}
	st, _ := stStore.Load()
	if st.Configs["app"].Checksum != expectedB {
		t.Fatalf("state checksum = %q, want %q", st.Configs["app"].Checksum, expectedB)
	}
}

// TestE2ESeveralConfigurationsRefused: a new node bound to two configurations
// applies none and reports why, and comes back to normal when one is left.
//
// The node must be new: the server lists all the bound names only to a node that sends no
// checksum. A name added to a node that has a configuration is not visible (see
// doc/agent/STATUS.md).
func TestE2ESeveralConfigurationsRefused(t *testing.T) {
	srv := startServerWrapped(t)
	csA := seedConfig(t, srv.db, "a", []byte("// mof a"))
	seedConfig(t, srv.db, "b", []byte("// mof b"))
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "a")
	linkConfig(t, srv.db, e2eAgentID, "b")
	disableQuarantine(t, srv.db)
	eng, fs, stStore, _, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("a", csA)}

	if err := eng.Run(context.Background()); err == nil {
		t.Fatal("two configurations: Run must fail")
	}
	st, _ := stStore.Load()
	if srv.rec.configContentCalls() != 0 || fs.applied {
		t.Fatalf("two configurations: downloads = %d, applied = %v", srv.rec.configContentCalls(), fs.applied)
	}
	if len(st.ConfigNames) != 0 || st.LastRun.ErrorCode != "multiple_configurations" {
		t.Fatalf("two configurations: names = %v, code = %q", st.ConfigNames, st.LastRun.ErrorCode)
	}
	var status, additional string
	if err := srv.db.QueryRow(`SELECT status, additional_data FROM reports WHERE agent_id = ?`, e2eAgentID).Scan(&status, &additional); err != nil {
		t.Fatalf("read report: %v", err)
	}
	if status != "Failure" || !strings.Contains(additional, "multiple-configurations-unsupported") {
		t.Fatalf("report: status = %q, additional data = %s", status, additional)
	}

	mustExecDB(t, srv.db, `DELETE FROM agent_configurations WHERE configuration_name = 'b'`)
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("one configuration again: %v", err)
	}
	if st, _ = stStore.Load(); st.Configs["a"].Checksum != csA || agentState(t, srv) != "Success" {
		t.Fatalf("one configuration again: %+v, server state %q", st.Configs, agentState(t, srv))
	}
}

// TestE2ESwitchConfiguration: the administrator binds the node to another configuration.
// The node takes it at the next refresh, except during a maintenance, and can go back.
func TestE2ESwitchConfiguration(t *testing.T) {
	srv := startServerWrapped(t)
	sums := map[string]string{"web": seedConfig(t, srv.db, "web", []byte("// mof web")), "sql": seedConfig(t, srv.db, "sql", []byte("// mof sql"))}
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "web")
	disableQuarantine(t, srv.db)
	eng, fs, stStore, _, _ := newE2EEngine(t, srv, false)
	rebind := func(name string) {
		mustExecDB(t, srv.db, `UPDATE agent_configurations SET configuration_name = ? WHERE agent_id = ?`, name, e2eAgentID)
	}
	cycle := func(step, want string, applied bool) {
		t.Helper()
		fs.applied = false
		fs.metaEntries = []string{metaDataEntry(want, sums[want])}
		if err := eng.Run(context.Background()); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		st, _ := stStore.Load()
		if fs.applied != applied || len(st.ConfigNames) != 1 || st.ConfigNames[0] != want || st.Configs[want].Checksum != sums[want] || len(st.Configs) != 1 {
			t.Fatalf("%s: applied = %v, state = %v %+v, want %s", step, fs.applied, st.ConfigNames, st.Configs, want)
		}
		if got := agentState(t, srv); got != "Success" {
			t.Fatalf("%s: server state = %q", step, got)
		}
	}
	cycle("first pull", "web", true)
	cycle("no change", "web", false)
	setMaintenance(t, srv.db, e2eAgentID)
	rebind("sql")
	cycle("bound to sql during a maintenance", "web", false)
	mustExecDB(t, srv.db, `UPDATE agents SET maintenance = 0 WHERE agent_id = ?`, e2eAgentID)
	cycle("end of the maintenance", "sql", true)
	cycle("no change", "sql", false)
	rebind("web")
	cycle("back to web", "web", true)

	// Bound to nothing: the node keeps what it has.
	mustExecDB(t, srv.db, `DELETE FROM agent_configurations WHERE agent_id = ?`, e2eAgentID)
	fs.applied = false
	_ = eng.Run(context.Background())
	if st, _ := stStore.Load(); fs.applied || st.Configs["web"].Checksum != sums["web"] || st.ConfigNames[0] != "web" {
		t.Fatalf("bound to nothing: applied = %v, state = %+v", fs.applied, st.Configs)
	}
}

func agentState(t *testing.T, srv *e2eSrv) string {
	t.Helper()
	var s string
	if err := srv.db.QueryRow(`SELECT state FROM agents WHERE agent_id = ?`, e2eAgentID).Scan(&s); err != nil {
		t.Fatalf("query agent state: %v", err)
	}
	return s
}

// TestE2EChecksumTamperRefused: a middleman rewrites the Checksum header; the
// agent refuses (VerifyChecksum fails closed), never applies, leaves state and
// work dir untouched.
func TestE2EChecksumTamperRefused(t *testing.T) {
	srv := startServerWrapped(t)
	mof := []byte("// mof app")
	expected := seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)
	srv.rec.tamperChecksum("app", strings.Repeat("0", 64))

	eng, fs, _, work, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", expected)}

	if err := eng.Run(context.Background()); err == nil {
		t.Fatalf("Run must error when the Checksum header is tampered")
	}
	if fs.applied {
		t.Fatalf("apply must never be called for a tampered download")
	}
	if lenDir(filepath.Join(work.Root(), "configs")) > 0 {
		t.Fatalf("no MOF must be stored under configs for a tampered download")
	}
	if lenDir(filepath.Join(work.Root(), "run")) > 0 {
		t.Fatalf("no run directory must leak for a tampered download")
	}
}

// TestE2EMOFBodyTamperRefused: a middleman alters one body byte; same fail-closed
// assertions as the checksum tamper.
func TestE2EMOFBodyTamperRefused(t *testing.T) {
	srv := startServerWrapped(t)
	mof := []byte("// mof app")
	expected := seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)
	srv.rec.tamperBody("app")

	eng, fs, _, work, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", expected)}

	if err := eng.Run(context.Background()); err == nil {
		t.Fatalf("Run must error when the MOF body is tampered")
	}
	if fs.applied {
		t.Fatalf("apply must never be called for a tampered body")
	}
	if lenDir(filepath.Join(work.Root(), "configs")) > 0 {
		t.Fatalf("no MOF must be stored under configs for a tampered body")
	}
	if lenDir(filepath.Join(work.Root(), "run")) > 0 {
		t.Fatalf("no run directory must leak for a tampered body")
	}
}

// TestE2EMaintenanceNodeDownloadsNothing: a node in maintenance is frozen; the
// agent downloads and applies nothing and the run result is ok.
func TestE2EMaintenanceNodeDownloadsNothing(t *testing.T) {
	srv := startServerWrapped(t)
	mof := []byte("// mof app")
	seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	setMaintenance(t, srv.db, e2eAgentID)

	eng, fs, stStore, _, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", hashOf(mof))}

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if srv.rec.configContentCalls() != 0 {
		t.Fatalf("maintenance node must not download configuration")
	}
	if fs.applied {
		t.Fatalf("maintenance node must not apply")
	}
	st, _ := stStore.Load()
	if st.LastRun.Result != state.ResultOK {
		t.Fatalf("last run result = %q, want ok", st.LastRun.Result)
	}
}

// TestE2EGatedNodeDownloadsNothing: a node whose deployment-ring gate is closed
// is frozen; nothing is downloaded or applied.
func TestE2EGatedNodeDownloadsNothing(t *testing.T) {
	srv := startServerWrapped(t)
	mof := []byte("// mof app")
	seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	seedClosedGate(t, srv.db, e2eAgentID)

	eng, fs, stStore, _, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", hashOf(mof))}

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if srv.rec.configContentCalls() != 0 {
		t.Fatalf("gated node must not download configuration")
	}
	if fs.applied {
		t.Fatalf("gated node must not apply")
	}
	st, _ := stStore.Load()
	if st.LastRun.Result != state.ResultOK {
		t.Fatalf("last run result = %q, want ok", st.LastRun.Result)
	}
}

// TestE2EQuarantinedNodeKeepsState: a quarantined (tagless) node is frozen by the
// server at GetDscAction (PullGateDecision reports Blocked for a quarantined node,
// so the server answers OK and assigns nothing). The agent keeps its state
// byte-identical and never downloads or applies.
func TestE2EQuarantinedNodeKeepsState(t *testing.T) {
	srv := startServerWrapped(t)
	mof := []byte("// mof app")
	seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	setQuarantineOn(t, srv.db, e2eAgentID)

	eng, fs, stStore, work, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", hashOf(mof))}
	before, _ := stStore.Load()

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run must not error for a frozen quarantined node: %v", err)
	}
	st, _ := stStore.Load()
	if st.LastRun.Result != state.ResultOK {
		t.Fatalf("last run result = %q, want ok", st.LastRun.Result)
	}
	if fs.applied {
		t.Fatalf("quarantined node must not apply")
	}
	if srv.rec.configContentCalls() != 0 {
		t.Fatalf("quarantined node must not be allowed to download (%d calls)", srv.rec.configContentCalls())
	}
	if lenDir(filepath.Join(work.Root(), "configs")) > 0 {
		t.Fatalf("quarantined node must not store a MOF")
	}
	if got := st.AppliedChecksumOf("app"); got != before.AppliedChecksumOf("app") {
		t.Fatalf("quarantined node state changed: %q -> %q", before.AppliedChecksumOf("app"), got)
	}
}

// moduleInstance is a resource as the DSC compiler writes it.
func moduleInstance(name, version string) string {
	return "instance of R as $R1ref\n{\nResourceID = \"[R]x\";\n ModuleName = \"" + name + "\";\n ModuleVersion = \"" + version + "\";\n};\n"
}

// TestE2EModuleDownloadVerified: the engine downloads and installs the module that a MOF
// needs. The next version of the configuration, with the same module and a new one,
// installs only the new one; a new version of the module lives beside the first.
func TestE2EModuleDownloadVerified(t *testing.T) {
	srv := startServerWrapped(t)
	for _, m := range [][2]string{{"M", "1.0.0"}, {"N", "2.0"}, {"M", "1.1.0"}} {
		// The server keeps the files at the root of the zip.
		zip := makeTestZip(t, m[0]+".psd1", "DSCResources/R/R.psm1")
		seedModule(t, srv.db, m[0], m[1], strings.ToUpper(hex.EncodeToString(sha256Sum(zip))), zip)
	}
	steps := []struct{ mof, want string }{
		{moduleInstance("M", "1.0.0"), "M/1.0.0"},
		{moduleInstance("M", "1.0.0") + moduleInstance("N", "2.0"), "M/1.0.0 N/2.0"},
		{moduleInstance("M", "1.1.0"), "M/1.0.0 M/1.1.0 N/2.0"},
	}
	seedConfig(t, srv.db, "app", []byte(steps[0].mof))
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)
	eng, fs, stStore, _, modRoot := newE2EEngine(t, srv, false)
	for i, step := range steps {
		if i > 0 {
			mustExecDB(t, srv.db, `UPDATE configuration_model SET mof_file = ?, mof_sha256 = '' WHERE name = 'app'`, []byte(step.mof))
		}
		fs.applied = false
		fs.metaEntries = []string{metaDataEntry("app", hashOf([]byte(step.mof)))}
		if err := eng.Run(context.Background()); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if st, _ := stStore.Load(); !fs.applied || st.Configs["app"].Checksum != hashOf([]byte(step.mof)) {
			t.Fatalf("step %d: not applied", i)
		}
		manifests, _ := filepath.Glob(filepath.Join(modRoot, "*", "*", "*.psd1"))
		var got []string
		for _, m := range manifests {
			rel, _ := filepath.Rel(modRoot, filepath.Dir(m))
			got = append(got, filepath.ToSlash(rel))
		}
		if strings.Join(got, " ") != step.want {
			t.Fatalf("step %d: installed %q, want %s", i, got, step.want)
		}
	}
}

// TestE2EDriftCorrectionUsesStoredMOF: in ApplyAndAutoCorrect, a drift detected by
// TestState re-applies the stored MOF with zero new downloads.
func TestE2EDriftCorrectionUsesStoredMOF(t *testing.T) {
	srv := startServerWrapped(t)
	mof := []byte("// mof app")
	expected := seedConfig(t, srv.db, "app", mof)
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)

	eng, fs, stStore, work, _ := newE2EEngine(t, srv, false)
	fs.metaEntries = []string{metaDataEntry("app", expected)}
	eng.Config.Policy.ConfigurationMode = "ApplyAndAutoCorrect"

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	applyCountAfterFirst := fs.applyCount
	firstDownloads := srv.rec.configContentCalls()

	storeMof(t, work, "app", expected, mof)
	fs.drift = true

	if err := eng.RunConsistency(context.Background()); err != nil {
		t.Fatalf("RunConsistency: %v", err)
	}
	if srv.rec.configContentCalls() != firstDownloads {
		t.Fatalf("drift correction must use the stored MOF, got %d new downloads", srv.rec.configContentCalls()-firstDownloads)
	}
	if fs.applyCount <= applyCountAfterFirst {
		t.Fatalf("drift correction must re-apply the stored MOF")
	}
	st, _ := stStore.Load()
	if st.Configs["app"].Checksum != expected {
		t.Fatalf("state checksum changed: %q", st.Configs["app"].Checksum)
	}
}

func hashOf(b []byte) string { return hex.EncodeToString(sha256Sum(b)) }

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// makeTestZip builds a real (valid) zip archive to exercise the module installer.
func makeTestZip(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		if _, err := zw.Create(name); err != nil {
			t.Fatalf("zip create: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

// storeMof writes the trusted MOF for name/checksum under the work layout.
func storeMof(t *testing.T, work *paths.Layout, name, checksum string, mof []byte) {
	t.Helper()
	dir, err := work.VersionDir(name, checksum)
	if err != nil {
		t.Fatalf("VersionDir: %v", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	p, err := work.MOFPath(name, checksum)
	if err != nil {
		t.Fatalf("MOFPath: %v", err)
	}
	if err := os.WriteFile(p, mof, 0o600); err != nil {
		t.Fatalf("write MOF: %v", err)
	}
}

// lenDir returns the number of directory entries, or -1 when the dir is absent.
func lenDir(dir string) int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return -1
	}
	return len(ents)
}

// TestE2EIdleRefreshIsNotListed: the server lists the apply in the DSC reports of
// the node and not the refreshes that follow, but still sees the node.
func TestE2EIdleRefreshIsNotListed(t *testing.T) {
	srv := startServerWrapped(t)
	expected := seedConfig(t, srv.db, "app", []byte("// mof app"))
	seedAgent(t, srv.db, e2eAgentID, e2eNodeName, "OK", "app")
	disableQuarantine(t, srv.db)

	eng, fs, _, _, _ := newE2EEngine(t, srv, false)
	jobs := 0
	eng.NewJobID = func() string { jobs++; return fmt.Sprintf("00000000-0000-4000-8000-%012d", jobs) }
	fs.metaEntries = []string{metaDataEntry("app", expected)}
	for i := 0; i < 4; i++ {
		if err := eng.Run(context.Background()); err != nil {
			t.Fatalf("Run %d: %v", i, err)
		}
		if i == 0 {
			mustExecDB(t, srv.db, `UPDATE agents SET last_communication = NULL WHERE agent_id = '`+e2eAgentID+`'`)
		}
	}
	var all, listed int
	if err := srv.db.QueryRow(`SELECT COUNT(*), SUM(mof_applied) FROM reports WHERE agent_id = ?`, e2eAgentID).Scan(&all, &listed); err != nil {
		t.Fatalf("read reports: %v", err)
	}
	if all != 4 || listed != 1 {
		t.Fatalf("%d reports, %d listed, want 4 and 1", all, listed)
	}
	var nodeState, applied string
	var seen bool
	if err := srv.db.QueryRow(`SELECT state, applied_config_checksum, last_communication IS NOT NULL FROM agents WHERE agent_id = ?`, e2eAgentID).Scan(&nodeState, &applied, &seen); err != nil {
		t.Fatalf("read agent: %v", err)
	}
	if nodeState != "Success" || applied != expected || !seen {
		t.Fatalf("server has state=%q checksum=%q seen=%v, want Success, %q and true", nodeState, applied, seen, expected)
	}
}
