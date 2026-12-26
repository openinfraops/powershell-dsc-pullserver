package lcm

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/psrun"
)

// Embedded script names (WP6). They match the Path registered in scripts.
const (
	getLcmSettingsScript  = "get-lcm-settings"
	setLcmAgentModeScript = "set-lcm-agent-mode"
	restoreLcmModeScript  = "restore-lcm-mode"
	cleanLcmScript        = "clean-lcm"
)

// scriptRunner runs an embedded, hash-verified PowerShell script. It is
// satisfied by *psrun.Runner.
type scriptRunner interface {
	Run(ctx context.Context, s psrun.Script) (psrun.Result, error)
}

// scriptManager is the Manager that drives the LCM with the embedded scripts. It
// has no build tag so that its decisions are tested on Linux; only the constructor
// is specific to Windows. Values are passed as validated arguments or as data in a
// file, never as script text.
type scriptManager struct {
	run     scriptRunner
	workDir string // protected directory of the agent
	confDir string // System32\Configuration, where the LCM keeps its documents
}

// call runs a script and turns a non-zero exit code into an error: psrun returns a
// nil error in that case.
func (m *scriptManager) call(ctx context.Context, name string, args ...string) (psrun.Result, error) {
	res, err := m.run.Run(ctx, psrun.Script{Name: name, Args: args})
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return res, fmt.Errorf("script %s exited with code %d: %s", name, res.ExitCode, logx.Escape(string(res.Stderr)))
	}
	return res, nil
}

// Read returns the current LCM settings.
func (m *scriptManager) Read(ctx context.Context) (Settings, error) {
	res, err := m.call(ctx, getLcmSettingsScript)
	if err != nil {
		return Settings{}, fmt.Errorf("lcm: read settings: %w", err)
	}
	s, err := settingsFromJSON(res.Value)
	if err != nil {
		return Settings{}, fmt.Errorf("lcm: read settings: %w", err)
	}
	return s, nil
}

// Neutralise makes the LCM inert, then reads it back.
func (m *scriptManager) Neutralise(ctx context.Context, certificateID string) error {
	cur, err := m.Read(ctx)
	if err != nil {
		return fmt.Errorf("lcm: neutralise: %w", err)
	}
	if IsNeutral(cur) && UsesCertificate(cur, certificateID) {
		return nil
	}
	if err := os.MkdirAll(m.workDir, 0o700); err != nil {
		return fmt.Errorf("lcm: neutralise: work directory: %w", err)
	}
	args := []string{"-WorkDir", m.workDir}
	if keep := cur.CertificateID; certificateID == "" && keep != "" {
		args = append(args, "-CertificateID", keep)
	} else if certificateID != "" {
		args = append(args, "-CertificateID", certificateID)
	}
	if _, err := m.call(ctx, setLcmAgentModeScript, args...); err != nil {
		return fmt.Errorf("lcm: neutralise: %w", err)
	}
	after, err := m.Read(ctx)
	if err != nil {
		return fmt.Errorf("lcm: neutralise: read back: %w", err)
	}
	if !IsNeutral(after) {
		return fmt.Errorf("lcm: neutralise: the LCM is still not neutral (refresh mode %q, configuration mode %q)",
			logx.Escape(after.RefreshMode), logx.Escape(after.ConfigurationMode))
	}
	if !UsesCertificate(after, certificateID) {
		return fmt.Errorf("lcm: neutralise: the LCM did not take the certificate %s", certificateID)
	}
	return nil
}

// Clean runs clean-lcm.ps1, then reads the LCM back: it must still be neutral.
func (m *scriptManager) Clean(ctx context.Context, backupDir string) (Cleaned, error) {
	res, err := m.call(ctx, cleanLcmScript, "-ConfigurationDir", m.confDir, "-BackupDir", backupDir)
	if err != nil {
		return Cleaned{}, fmt.Errorf("lcm: clean: %w", err)
	}
	var c Cleaned
	c.PendingRemoved, _ = res.Value["PendingRemoved"].(bool)
	if n, ok := res.Value["Moved"].(float64); ok {
		c.Moved = int(n)
	}
	problems, _ := res.Value["Problems"].([]any)
	for _, p := range problems {
		c.Problems = append(c.Problems, logx.Escape(fmt.Sprint(p)))
	}
	after, err := m.Read(ctx)
	if err != nil {
		return c, fmt.Errorf("lcm: clean: read back: %w", err)
	}
	if !IsNeutral(after) {
		return c, fmt.Errorf("lcm: clean: the LCM is not neutral any more")
	}
	return c, nil
}

// Restore reapplies prev, then reads the LCM back and compares.
func (m *scriptManager) Restore(ctx context.Context, prev Settings) error {
	file, err := m.writeSettingsFile(prev)
	if err != nil {
		return fmt.Errorf("lcm: restore: %w", err)
	}
	defer os.Remove(file)
	if _, err := m.call(ctx, restoreLcmModeScript, "-WorkDir", m.workDir, "-SettingsFile", file); err != nil {
		return fmt.Errorf("lcm: restore: %w", err)
	}
	after, err := m.Read(ctx)
	if err != nil {
		return fmt.Errorf("lcm: restore: read back: %w", err)
	}
	if diff := differences(prev, after); len(diff) > 0 {
		return fmt.Errorf("lcm: restore: not restored: %s", strings.Join(diff, ", "))
	}
	return nil
}

func (m *scriptManager) writeSettingsFile(s Settings) (string, error) {
	data, err := settingsToJSON(s)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(m.workDir, 0o700); err != nil {
		return "", fmt.Errorf("work directory: %w", err)
	}
	f, err := os.CreateTemp(m.workDir, "lcm-previous-*.json")
	if err != nil {
		return "", err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("write settings file: %w", werr)
	}
	return f.Name(), nil
}

// differences names the settings that are not as they were: modes, reboot
// settings, certificate and server URLs.
func differences(want, got Settings) []string {
	var out []string
	check := func(name string, equal bool) {
		if !equal {
			out = append(out, name)
		}
	}
	check("RefreshMode", strings.EqualFold(want.RefreshMode, got.RefreshMode))
	check("ConfigurationMode", strings.EqualFold(want.ConfigurationMode, got.ConfigurationMode))
	check("RebootNodeIfNeeded", want.RebootNodeIfNeeded == got.RebootNodeIfNeeded)
	check("ActionAfterReboot", strings.EqualFold(rebootAction(want), rebootAction(got)))
	check("CertificateID", strings.EqualFold(want.CertificateID, got.CertificateID))
	check("ConfigurationDownloadManagers", sameURLs(want.DownloadManagers, got.DownloadManagers))
	check("ResourceModuleManagers", sameURLs(want.ModuleManagers, got.ModuleManagers))
	check("ReportManagers", sameURLs(want.ReportManagers, got.ReportManagers))
	return out
}

func sameURLs(a, b []WebManager) bool {
	return strings.Join(urls(a), "\n") == strings.Join(urls(b), "\n")
}

func urls(list []WebManager) []string {
	out := make([]string, 0, len(list))
	for _, m := range list {
		out = append(out, strings.ToLower(strings.TrimRight(m.ServerURL, "/")))
	}
	sort.Strings(out)
	return out
}
