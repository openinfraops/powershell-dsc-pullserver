package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/enrol"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

func loadState(t *testing.T, ta *testApp) state.State {
	t.Helper()
	st, err := ta.stateStore().Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	return st
}

// recordingSink keeps the event IDs that reach the Windows event log.
type recordingSink struct{ ids []uint32 }

func (s *recordingSink) Log(id uint32, _ logx.Level, _ string) { s.ids = append(s.ids, id) }

// TestLcmNeutralisePersistsFirst: the previous settings are on disk before the LCM
// changes, are never overwritten, and a failure is an exit code.
func TestLcmNeutralisePersistsFirst(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	ta.lcm.s = pullLCM()
	seen := ""
	ta.lcm.onChange = func() {
		if prev := loadState(t, ta).LCMPrevious; prev != nil {
			seen = prev.ConfigurationMode
		}
	}
	if code := ta.Run([]string{"lcm", "neutralise"}); code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, ta.stderr)
	}
	if seen != "ApplyAndMonitor" {
		t.Fatalf("saved before the change: %q, want the previous settings", seen)
	}
	if st := loadState(t, ta); st.LCMStatus != state.LCMNeutral {
		t.Fatalf("status = %q", st.LCMStatus)
	}
	// Somebody changed the LCM: the first saved value stays.
	ta.lcm.s = pullLCM()
	ta.lcm.s.ConfigurationMode = "ApplyAndAutoCorrect"
	if code := ta.Run([]string{"lcm", "neutralise"}); code != 0 {
		t.Fatalf("second neutralise: code = %d", code)
	}
	if st := loadState(t, ta); st.LCMPrevious.ConfigurationMode != "ApplyAndMonitor" {
		t.Fatalf("the saved settings were overwritten: %+v", st.LCMPrevious)
	}
	ta.lcm.s, ta.lcm.neutralErr = pullLCM(), errors.New("still pulling")
	if code := ta.Run([]string{"lcm", "neutralise"}); code != 1 {
		t.Fatalf("code = %d when the LCM could not be neutralised, want 1", code)
	}
}

// TestNoCycleUntilLcmNeutral: no cycle runs while the LCM is not neutral or cannot
// be read; the status and event 1400 say so; the cycles resume by themselves.
func TestNoCycleUntilLcmNeutral(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	sink := &recordingSink{}
	runs := 0
	cycle := ta.guarded(logx.New(nil, logx.LevelInfo, sink), func(context.Context) error { runs++; return nil })

	ta.lcm.s = pullLCM()
	_ = cycle(context.Background())
	if runs != 0 || loadState(t, ta).LCMStatus != state.LCMNotNeutral {
		t.Fatalf("not neutral: %d runs, status %q", runs, loadState(t, ta).LCMStatus)
	}
	if len(sink.ids) != 1 || sink.ids[0] != 1400 {
		t.Fatalf("events = %v, want 1400", sink.ids)
	}
	if ta.Run([]string{"status"}) != 0 || !strings.Contains(ta.stdout.String(), "dsc-agent lcm neutralise") {
		t.Fatalf("status does not give the command to run: %s", ta.stdout)
	}
	ta.lcm.readErr = errors.New("access denied")
	_ = cycle(context.Background())
	if runs != 0 || loadState(t, ta).LCMStatus != state.LCMUnreadable {
		t.Fatalf("unreadable: %d runs, status %q", runs, loadState(t, ta).LCMStatus)
	}
	ta.lcm.readErr, ta.lcm.s = nil, neutralLCM()
	_ = cycle(context.Background())
	if runs != 1 || loadState(t, ta).LCMStatus != state.LCMNeutral {
		t.Fatalf("neutral again: %d runs, status %q", runs, loadState(t, ta).LCMStatus)
	}
	if ta.lcm.neutral {
		t.Fatal("the service neutralised the LCM")
	}
}

// TestNoEnrolmentUntilLcmNeutral: neither the service nor the command registers
// while the LCM is not neutral, and a one-shot key file is not consumed.
func TestNoEnrolmentUntilLcmNeutral(t *testing.T) {
	dir := t.TempDir()
	ta := newTestApp(t, dir)
	attempts := 0
	ta.EnrolAttempt = enrolmentAttempt(enrol.Result{AgentID: "11111111-1111-1111-1111-111111111111", Outcome: enrol.OutcomeEnrolled}, nil, func([]byte) { attempts++ })
	keyFile := filepath.Join(dir, "one-shot.key")
	if err := os.WriteFile(keyFile, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string]func(){
		"not neutral": func() { ta.lcm.s, ta.lcm.readErr = pullLCM(), nil },
		"unreadable":  func() { ta.lcm.readErr = errors.New("denied") },
	} {
		set()
		if code := ta.Run([]string{"enroll", "--key-file", keyFile}); code != 1 {
			t.Fatalf("%s: enroll code = %d, want 1", name, code)
		}
		if _, err := os.Stat(keyFile); err != nil {
			t.Fatalf("%s: the one-shot key file was consumed", name)
		}
	}
	if err := ta.Enrolment().Set([]byte("k")); err != nil {
		t.Fatal(err)
	}
	logger := logx.New(nil, logx.LevelInfo, nil)
	if done, err := ta.ensureEnrolled(context.Background(), logger); done || err != nil || attempts != 0 {
		t.Fatalf("service: done = %v, err = %v, attempts = %d", done, err, attempts)
	}
	ta.lcm.s, ta.lcm.readErr = neutralLCM(), nil
	if done, _ := ta.ensureEnrolled(context.Background(), logger); !done || attempts != 1 {
		t.Fatalf("after neutralising: done = %v, attempts = %d", done, attempts)
	}
}

// TestLcmRestoreTellsWhatRemains: the output names the servers, the registration
// key and what could not be captured; a failed restore prints the saved settings
// and keeps them.
func TestLcmRestoreTellsWhatRemains(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	prev := pullLCM()
	save := func() {
		if err := ta.stateStore().Update(func(s *state.State) error { s.LCMPrevious = &prev; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	save()
	ta.lcm.restoreErr = errors.New("refused")
	if code := ta.Run([]string{"lcm", "restore"}); code != 1 {
		t.Fatalf("failed restore: code = %d, want 1", code)
	}
	if !strings.Contains(ta.stderr.String(), "https://pull.example.com/svc") || loadState(t, ta).LCMPrevious == nil {
		t.Fatalf("failed restore: the settings must be printed and kept: %s", ta.stderr)
	}
	ta.lcm.restoreErr = nil
	if code := ta.Run([]string{"lcm", "restore"}); code != 0 {
		t.Fatalf("restore: code = %d, stderr = %s", code, ta.stderr)
	}
	for _, want := range []string{"https://pull.example.com/svc", "registration key", "[PartialConfiguration]Base"} {
		if !strings.Contains(ta.stdout.String(), want) {
			t.Errorf("the output does not mention %q: %s", want, ta.stdout)
		}
	}
	if st := loadState(t, ta); st.LCMPrevious != nil || st.LCMStatus != state.LCMNotNeutral {
		t.Fatalf("after a verified restore: %+v, status %q", st.LCMPrevious, st.LCMStatus)
	}
}

// TestLcmNeutraliseCleansOnlyTheLcm: what the LCM left is cleaned at the migration,
// never what the agent applied since. A problem does not stop the migration.
func TestLcmNeutraliseCleansOnlyTheLcm(t *testing.T) {
	ta := newTestApp(t, t.TempDir())
	run := func(step string, cleans int) {
		t.Helper()
		if code := ta.Run([]string{"lcm", "neutralise"}); code != 0 {
			t.Fatalf("%s: code = %d, stderr = %s", step, code, ta.stderr)
		}
		if ta.lcm.cleans != cleans {
			t.Fatalf("%s: cleaned %d times, want %d", step, ta.lcm.cleans, cleans)
		}
	}
	set := func(checksum string, reboot *state.RebootState) {
		t.Helper()
		if err := ta.stateStore().Update(func(st *state.State) error {
			st.Configs = map[string]state.ConfigState{"web": {Checksum: checksum}}
			st.Reboot = reboot
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	ta.lcm.s, ta.lcm.cleaned = pullLCM(), lcm.Cleaned{PendingRemoved: true, Moved: 3, Problems: []string{"one file is locked"}}
	run("migration", 1)
	if out := ta.stdout.String(); !strings.Contains(out, "pending configuration") || !strings.Contains(out, "3 files") {
		t.Fatalf("stdout = %q", out)
	}
	if !strings.Contains(ta.stderr.String(), "one file is locked") {
		t.Fatalf("stderr = %q", ta.stderr)
	}
	run("again, nothing applied yet", 2)
	set("abc", nil)
	run("upgrade of a node in service", 2)
	set("", &state.RebootState{})
	run("the agent waits for a reboot", 2)
	set("abc", nil)
	ta.lcm.s, ta.lcm.cleanErr = pullLCM(), errors.New("access denied")
	run("somebody configured the LCM again", 3)
	if !strings.Contains(ta.stderr.String(), "access denied") {
		t.Fatalf("stderr = %q", ta.stderr)
	}
}
