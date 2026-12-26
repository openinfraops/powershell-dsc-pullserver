package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// lcmTimeout bounds a command that changes the LCM: it reads, compiles, applies
// and reads back.
const lcmTimeout = 15 * time.Minute

// errNothingToRestore: no LCM settings were saved.
var errNothingToRestore = errors.New("no previous LCM settings recorded; nothing to restore")

// runLcm exposes the LCM management subcommands: show, neutralise and restore.
func (a *App) runLcm(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(a.Stderr, "usage: dsc-agent lcm <show|neutralise|restore>")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), lcmTimeout)
	defer cancel()
	switch args[0] {
	case "show":
		return a.lcmShow(ctx)
	case "neutralise":
		if err := a.neutraliseLCM(ctx); err != nil {
			a.errorf("lcm neutralise: %v", err)
			return 1
		}
		fmt.Fprintln(a.Stdout, "the LCM is neutral")
		return 0
	case "restore":
		if err := a.restoreLCM(ctx); err != nil {
			a.errorf("lcm restore: %v", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintln(a.Stderr, "usage: dsc-agent lcm <show|neutralise|restore>")
		return 2
	}
}

func (a *App) lcmShow(ctx context.Context) int {
	s, err := a.lcmManager().Read(ctx)
	if err != nil {
		a.errorf("lcm show: %v", err)
		return 1
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		a.errorf("lcm show: %v", err)
		return 1
	}
	fmt.Fprintln(a.Stdout, string(data))
	return 0
}

// neutraliseLCM is the only code that neutralises the LCM. The current settings
// are saved before anything is changed, and a saved value is never overwritten: it
// is the only copy of what the LCM was before the agent. A nil error means that
// the LCM was read back as neutral.
func (a *App) neutraliseLCM(ctx context.Context) error {
	m := a.lcmManager()
	cur, err := m.Read(ctx)
	if err != nil {
		return fmt.Errorf("read the LCM settings: %w", err)
	}
	st, err := a.stateStore().Load()
	if err != nil {
		return fmt.Errorf("load state: %w", err)
	}
	want := st.WindowsCert
	if former := st.FormerCert.Thumbprint; former != "" && lcm.UsesCertificate(cur, former) {
		want = "" // after a rotation: it still reads the applied configuration (see credentialKey)
	}
	changed := !lcm.IsNeutral(cur)
	if changed || !lcm.UsesCertificate(cur, want) {
		cur.LCMState, cur.LCMStateDetail = "", "" // a state, not a setting
		if err := a.stateStore().Update(func(st *state.State) error {
			if st.LCMPrevious == nil {
				st.LCMPrevious = &cur
			}
			return nil
		}); err != nil {
			return fmt.Errorf("save the previous LCM settings: %w", err)
		}
		if err := m.Neutralise(ctx, want); err != nil {
			return err
		}
	}
	a.recordLcmStatus(state.LCMNeutral)
	a.cleanLCM(ctx, m, changed)
	return nil
}

// cleanLCM removes what the LCM left behind. It only does so when the LCM was just
// neutralised or when the agent never applied anything: later, the documents and the
// history are those of the agent (an upgrade runs "lcm neutralise" again). The LCM is
// neutral already, so a problem is a warning.
func (a *App) cleanLCM(ctx context.Context, m lcm.Manager, changed bool) {
	st, err := a.stateStore().Load()
	if err != nil {
		a.errorf("lcm neutralise: warning: the LCM was not cleaned: load state: %v", err)
		return
	}
	applied := false
	for _, c := range st.Configs {
		applied = applied || c.Checksum != ""
	}
	if st.Reboot != nil || (applied && !changed) {
		return
	}
	backup := filepath.Join(filepath.Dir(a.ConfigPath), "lcm-history", time.Now().UTC().Format("20060102-150405"))
	done, err := m.Clean(ctx, backup)
	if done.PendingRemoved {
		fmt.Fprintln(a.Stdout, "the pending configuration of the LCM was removed")
	}
	if done.Moved > 0 {
		fmt.Fprintf(a.Stdout, "the DSC history (%d files) was moved to %s\n", done.Moved, backup)
	}
	for _, p := range done.Problems {
		a.errorf("lcm neutralise: warning: %s", p)
	}
	if err != nil {
		a.errorf("lcm neutralise: warning: the LCM was not cleaned: %v", err)
	}
}

// restoreLCM puts the saved settings back and says what the administrator still
// has to do. The saved settings are forgotten only after a verified restore; when
// it fails they are printed, because `uninstall --purge` may delete them next.
func (a *App) restoreLCM(ctx context.Context) error {
	st, err := a.stateStore().Load()
	if err != nil {
		return fmt.Errorf("load state: %w", err)
	}
	if st.LCMPrevious == nil {
		return errNothingToRestore
	}
	prev := *st.LCMPrevious
	if err := a.lcmManager().Restore(ctx, prev); err != nil {
		data, _ := json.MarshalIndent(prev, "", "  ")
		a.errorf("the previous LCM settings, to restore by hand:\n%s", data)
		return err
	}
	if err := a.stateStore().Update(func(s *state.State) error {
		s.LCMPrevious = nil
		s.LCMStatus = state.LCMNotNeutral
		return nil
	}); err != nil {
		return fmt.Errorf("the LCM is restored, but the saved settings could not be cleared: %w", err)
	}
	a.printRestored(prev)
	return nil
}

// printRestored lists what was put back and what only the administrator can redo.
func (a *App) printRestored(prev lcm.Settings) {
	out := func(format string, args ...any) { fmt.Fprintf(a.Stdout, format+"\n", args...) }
	out("LCM restored: refresh mode %s, configuration mode %s", prev.RefreshMode, prev.ConfigurationMode)
	servers := 0
	for _, group := range []struct {
		label string
		list  []lcm.WebManager
	}{{"configuration", prev.DownloadManagers}, {"module", prev.ModuleManagers}, {"report", prev.ReportManagers}} {
		for _, m := range group.list {
			servers++
			out("  %s server %s: %s", group.label, m.Name, m.ServerURL)
		}
	}
	if servers == 0 && len(prev.NotRestorable) == 0 {
		return
	}
	out("To do by the administrator:")
	if servers > 0 {
		out("  - The registration key cannot be read back from the LCM and is not restored. If the server refuses")
		out("    the node, apply the original meta-configuration again with its RegistrationKey.")
		out("  - The agent replaced the certificate of the node on the server when it registered: the LCM may have")
		out("    to register again before the server accepts it.")
	}
	for _, item := range prev.NotRestorable {
		out("  - Not restored, configure it again: %s", item)
	}
}
