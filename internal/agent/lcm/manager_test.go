package lcm

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/psrun"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/scripts"
	"github.com/openinfraops/powershell-dsc-pullserver/test/agent-scripts/pstest"
)

const thumb = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"

func pulling() Settings {
	return Settings{
		RefreshMode: "PULL", ConfigurationMode: "ApplyAndMonitor", ActionAfterReboot: "ContinueConfiguration",
		RebootNodeIfNeeded: true, CertificateID: thumb, RefreshIntervalMinutes: 40,
		DownloadManagers: []WebManager{{Name: "Pull$(1+1)", ServerURL: "https://pull.example.com/svc", ConfigurationNames: []string{"App"}}},
		ReportManagers:   []WebManager{{Name: "Rep", ServerURL: "https://pull.example.com/svc"}},
	}
}

// fakeLcm plays the scripts: a read returns the current settings, and the two
// other scripts replace them with next (when set).
type fakeLcm struct {
	cur      Settings
	next     *Settings
	exit     map[string]int
	calls    []psrun.Script
	settings []byte // content of the settings file seen by the restore script
}

func (f *fakeLcm) Run(_ context.Context, s psrun.Script) (psrun.Result, error) {
	f.calls = append(f.calls, s)
	for i, a := range s.Args {
		if a == "-SettingsFile" {
			f.settings, _ = os.ReadFile(s.Args[i+1])
		}
	}
	if code := f.exit[s.Name]; code != 0 {
		return psrun.Result{ExitCode: code, Stderr: []byte("access denied\r\nline 2")}, nil
	}
	if s.Name != getLcmSettingsScript {
		if f.next != nil {
			f.cur = *f.next
		}
		return psrun.Result{Value: map[string]any{"Status": "OK"}}, nil
	}
	raw, _ := settingsToJSON(f.cur)
	var v map[string]any
	_ = json.Unmarshal(raw, &v)
	return psrun.Result{Value: v}, nil
}

func (f *fakeLcm) count(name string) int {
	n := 0
	for _, c := range f.calls {
		if c.Name == name {
			n++
		}
	}
	return n
}

func newManager(t *testing.T, f *fakeLcm) *scriptManager {
	t.Helper()
	return &scriptManager{run: f, workDir: filepath.Join(t.TempDir(), "protected")}
}

func TestNeutraliseReadsBack(t *testing.T) {
	want := neutral()
	f := &fakeLcm{cur: pulling(), next: &want}
	m := newManager(t, f)
	if err := m.Neutralise(context.Background(), ""); err != nil {
		t.Fatalf("Neutralise: %v", err)
	}
	if f.count(getLcmSettingsScript) != 2 || f.count(setLcmAgentModeScript) != 1 {
		t.Fatalf("calls = %+v, want read, set, read", f.calls)
	}
	if got := strings.Join(f.calls[1].Args, " "); got != "-WorkDir "+m.workDir+" -CertificateID "+thumb {
		t.Fatalf("arguments = %q", got)
	}
	// Already neutral: only read.
	f.calls = nil
	if err := m.Neutralise(context.Background(), ""); err != nil || len(f.calls) != 1 {
		t.Fatalf("already neutral: err = %v, calls = %d, want one read", err, len(f.calls))
	}
}

// TestNeutraliseGivesTheCertificate: the certificate of the agent replaces the one of
// the LCM, on a neutral LCM too, and it is read back.
func TestNeutraliseGivesTheCertificate(t *testing.T) {
	agent := strings.Repeat("0a", 20)
	want := neutral()
	want.CertificateID = strings.ToUpper(agent)
	for name, cur := range map[string]Settings{"pulling": pulling(), "neutral": neutral()} {
		f := &fakeLcm{cur: cur, next: &want}
		m := newManager(t, f)
		if err := m.Neutralise(context.Background(), agent); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Join(f.calls[1].Args, " "); !strings.HasSuffix(got, "-CertificateID "+agent) {
			t.Fatalf("%s: arguments = %q", name, got)
		}
		f.calls = nil
		if err := m.Neutralise(context.Background(), agent); err != nil || len(f.calls) != 1 {
			t.Fatalf("%s, again: err = %v, calls = %d, want one read", name, err, len(f.calls))
		}
	}
	without := neutral()
	if err := newManager(t, &fakeLcm{cur: pulling(), next: &without}).Neutralise(context.Background(), agent); err == nil {
		t.Fatal("the LCM did not take the certificate: want an error")
	}
}

func TestNeutraliseOmitsEmptyCertificate(t *testing.T) {
	want := neutral()
	cur := pulling()
	cur.CertificateID = ""
	f := &fakeLcm{cur: cur, next: &want}
	if err := newManager(t, f).Neutralise(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.calls[1].Args, " "); strings.Contains(got, "CertificateID") {
		t.Fatalf("an empty certificate was passed: %q", got)
	}
}

// TestNeutraliseFailsOnNonZeroExit: psrun returns a nil error when a script exits
// with 1; that must not look like a success.
func TestNeutraliseFailsOnNonZeroExit(t *testing.T) {
	want := neutral()
	f := &fakeLcm{cur: pulling(), next: &want, exit: map[string]int{setLcmAgentModeScript: 1}}
	err := newManager(t, f).Neutralise(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("err = %v, want the stderr of the script", err)
	}
	if strings.ContainsAny(err.Error(), "\r\n") {
		t.Fatalf("the stderr is not escaped: %q", err)
	}
	f = &fakeLcm{cur: neutral(), exit: map[string]int{getLcmSettingsScript: 1}}
	if err := newManager(t, f).Neutralise(context.Background(), ""); err == nil || len(f.calls) != 1 {
		t.Fatalf("unreadable LCM: err = %v, calls = %d; want an error and nothing changed", err, len(f.calls))
	}
}

func TestNeutraliseFailsWhenNothingChanged(t *testing.T) {
	f := &fakeLcm{cur: pulling()} // the script says OK but the LCM did not change
	if err := newManager(t, f).Neutralise(context.Background(), ""); err == nil {
		t.Fatal("Neutralise must fail when the LCM is read back as not neutral")
	}
}

func TestRestoreVerifiesTheResult(t *testing.T) {
	good := pulling()
	good.RefreshMode = "Pull"
	if err := newManager(t, &fakeLcm{cur: neutral(), next: &good}).Restore(context.Background(), pulling()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	for name, change := range map[string]func(*Settings){
		"RefreshMode":                   func(s *Settings) { s.RefreshMode = "Push" },
		"ConfigurationMode":             func(s *Settings) { s.ConfigurationMode = "ApplyOnly" },
		"RebootNodeIfNeeded":            func(s *Settings) { s.RebootNodeIfNeeded = false },
		"ActionAfterReboot":             func(s *Settings) { s.ActionAfterReboot = "StopConfiguration" },
		"CertificateID":                 func(s *Settings) { s.CertificateID = "" },
		"ConfigurationDownloadManagers": func(s *Settings) { s.DownloadManagers = nil },
		"ReportManagers":                func(s *Settings) { s.ReportManagers = []WebManager{{ServerURL: "https://other"}} },
	} {
		got := pulling()
		change(&got)
		err := newManager(t, &fakeLcm{cur: neutral(), next: &got}).Restore(context.Background(), pulling())
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s not restored: err = %v, want an error that names it", name, err)
		}
	}
	f := &fakeLcm{cur: neutral(), exit: map[string]int{restoreLcmModeScript: 1}}
	if err := newManager(t, f).Restore(context.Background(), pulling()); err == nil {
		t.Error("Restore must fail when the script exits with 1")
	}
}

// TestRestorePassesSettingsAsData: no captured value reaches the command line; it
// is in a file of the protected directory, which is removed afterwards.
func TestRestorePassesSettingsAsData(t *testing.T) {
	good := pulling()
	f := &fakeLcm{cur: neutral(), next: &good}
	m := newManager(t, f)
	if err := m.Restore(context.Background(), pulling()); err != nil {
		t.Fatal(err)
	}
	args := f.calls[0].Args
	if len(args) != 4 || args[0] != "-WorkDir" || args[2] != "-SettingsFile" || filepath.Dir(args[3]) != m.workDir {
		t.Fatalf("arguments = %q", args)
	}
	if strings.Contains(strings.Join(args, " "), "example.com") {
		t.Fatalf("a captured value is on the command line: %q", args)
	}
	var in scriptSettings
	if err := json.Unmarshal(f.settings, &in); err != nil {
		t.Fatalf("settings file: %v", err)
	}
	if in.RefreshMode != "Pull" || in.RefreshIntervalMinutes != 40 || in.DownloadManagers[0].Name != "Pull$(1+1)" || in.DownloadManagers[0].ConfigurationNames[0] != "App" {
		t.Fatalf("settings file = %+v", in)
	}
	if left, _ := os.ReadDir(m.workDir); len(left) != 0 {
		t.Fatalf("the settings file was not removed: %v", left)
	}
}

// paramBlock returns the param(...) block of a script.
func paramBlock(t *testing.T, name string) string {
	t.Helper()
	data, err := scripts.Load(name)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, "\nparam(")
	if start < 0 {
		t.Fatalf("%s has no param block", name)
	}
	depth := 0
	for i := start + len("\nparam"); i < len(text); i++ {
		switch text[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return text[start+1 : i+1]
			}
		}
	}
	t.Fatalf("%s: unbalanced param block", name)
	return ""
}

// TestLcmArgumentsAcceptedByPowerShell binds the exact command line of psrun to the
// real param block of each LCM script, in a real PowerShell. A [bool] parameter, for
// example, cannot be bound through -File. The body is replaced because it needs the
// DSC compiler of Windows.
func TestLcmArgumentsAcceptedByPowerShell(t *testing.T) {
	shell := pstest.Shell(t)
	r := psrun.New(2 * time.Minute)
	dir := t.TempDir()
	r.SetScriptDir(dir)
	bound := map[string]string{}
	name := ""
	r.SetCommand(func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		probe := filepath.Join(dir, "probe.ps1")
		body := paramBlock(t, name) + "\nif ($CertificateID) { $c = $CertificateID } else { $c = '' }\n" +
			"Write-Output (ConvertTo-Json -Compress @{ Status = 'OK'; WorkDir = $WorkDir; Other = [string]$c + [string]$SettingsFile })\n"
		if err := os.WriteFile(probe, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		full := append([]string{}, args...)
		for i, a := range full {
			if a == "-File" {
				full[i+1] = probe
			}
		}
		return exec.CommandContext(ctx, shell, full...)
	})
	for _, s := range []psrun.Script{
		{Name: setLcmAgentModeScript, Args: []string{"-WorkDir", dir, "-CertificateID", thumb}},
		{Name: setLcmAgentModeScript, Args: []string{"-WorkDir", dir}},
		{Name: restoreLcmModeScript, Args: []string{"-WorkDir", dir, "-SettingsFile", filepath.Join(dir, "a b.json")}},
	} {
		name = s.Name
		res, err := r.Run(context.Background(), s)
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("%s %q: err = %v, exit code %d, stderr %s", s.Name, s.Args, err, res.ExitCode, res.Stderr)
		}
		bound["WorkDir"], _ = res.Value["WorkDir"].(string)
		bound["Other"], _ = res.Value["Other"].(string)
		want := ""
		if len(s.Args) == 4 {
			want = s.Args[3]
		}
		if bound["WorkDir"] != dir || bound["Other"] != want {
			t.Fatalf("%s %q: bound %v", s.Name, s.Args, bound)
		}
	}
	// The allow-list refuses an empty certificate before PowerShell is started.
	if _, err := r.Run(context.Background(), psrun.Script{Name: setLcmAgentModeScript, Args: []string{"-WorkDir", dir, "-CertificateID", ""}}); err == nil {
		t.Fatal("an empty certificate must be refused")
	}
}

// TestCleanReportsProblemsAndReadsBack: the problems of the script are returned with
// what was done, and the LCM must still be neutral afterwards.
func TestCleanReportsProblemsAndReadsBack(t *testing.T) {
	r := &cleanRunner{fakeLcm: fakeLcm{cur: neutral()}, value: map[string]any{
		"PendingRemoved": true, "Moved": float64(2), "Problems": []any{"locked\r\nfile"}}}
	m := &scriptManager{run: r, workDir: t.TempDir(), confDir: `C:\conf`}
	c, err := m.Clean(context.Background(), `C:\backup`)
	if err != nil || !c.PendingRemoved || c.Moved != 2 || len(c.Problems) != 1 || strings.Contains(c.Problems[0], "\n") {
		t.Fatalf("Clean = %+v, %v", c, err)
	}
	if got := strings.Join(r.args, " "); got != `-ConfigurationDir C:\conf -BackupDir C:\backup` {
		t.Fatalf("args = %s", got)
	}
	r.cur.RefreshMode = "Pull"
	if _, err := m.Clean(context.Background(), `C:\backup`); err == nil {
		t.Fatal("an LCM that pulls again must be an error")
	}
	r.exit = map[string]int{cleanLcmScript: 1}
	if _, err := m.Clean(context.Background(), `C:\backup`); err == nil {
		t.Fatal("a failed script must be an error")
	}
}

type cleanRunner struct {
	fakeLcm
	value map[string]any
	args  []string
}

func (c *cleanRunner) Run(ctx context.Context, s psrun.Script) (psrun.Result, error) {
	res, err := c.fakeLcm.Run(ctx, s)
	if s.Name == cleanLcmScript && res.ExitCode == 0 {
		c.args, res.Value = s.Args, c.value
	}
	return res, err
}
