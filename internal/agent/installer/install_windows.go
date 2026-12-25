//go:build windows

package installer

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// resetPeriod is one day in seconds: the service failure counter resets if the
// service has not failed for a day.
const resetPeriod = 86400

// Install creates or updates the DscAgent service and lays down the protected
// directories. It is idempotent: an existing service is reconfigured, not
// re-created. VERIFY(WP2): the service installs and runs on a real node, and
// the Event Log source renders event messages.
func Install(opts Options) error {
	if err := ensureDirs(opts); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("install: connect SCM: %w", err)
	}
	defer m.Disconnect()

	cfg := serviceConfig(opts)
	s, err := m.OpenService(ServiceName)
	switch {
	case err == nil:
		defer s.Close()
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("install: update service: %w", err)
		}
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		s, err = m.CreateService(ServiceName, opts.ExePath, cfg, RunArg)
		if err != nil {
			return fmt.Errorf("install: create service: %w", err)
		}
		defer s.Close()
	default:
		return fmt.Errorf("install: open service: %w", err)
	}

	if err := s.SetRecoveryActions(recoveryActions(), resetPeriod); err != nil {
		return fmt.Errorf("install: set recovery actions: %w", err)
	}
	// Without this flag the actions only run after a crash, not when the service
	// stops with an error code. Microsoft documents that the change takes effect the
	// next time the system starts, so it does not help before the first reboot.
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("install: set recovery on failures: %w", err)
	}

	if err := registerEventSource(); err != nil {
		return fmt.Errorf("install: register event log source: %w", err)
	}
	return nil
}

// messageFile is the message file of the event source: a file of the .NET Framework
// 4, which DSC needs, with a "%1" message for every event ID. It is not dsc-agent.exe:
// the binary has no message table, and a program that reads the event log loads the
// message file and can keep it open, which blocks the replacement of the binary while
// the service is stopped.
const (
	messageFile    = `%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll`
	eventSourceKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application\` + EventSource
)

// registerEventSource registers the Application event-log source, or corrects the
// message file of a source that an older version registered.
func registerEventSource() error {
	installErr := eventlog.Install(EventSource, messageFile, true, uint32(eventlog.Error|eventlog.Warning|eventlog.Info))
	if installErr == nil {
		return nil
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, eventSourceKey, registry.SET_VALUE)
	if err != nil {
		return errors.Join(installErr, err)
	}
	defer key.Close()
	return key.SetExpandStringValue("EventMessageFile", messageFile)
}

// stopTimeout bounds the wait for the service to stop: a running script has to end.
const stopTimeout = 90 * time.Second

// StopService stops the service and waits until it is stopped. A service that does
// not exist, or is already stopped, is not an error.
func StopService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("stop: connect SCM: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stop: open service: %w", err)
	}
	defer s.Close()
	asked := false
	for deadline := time.Now().Add(stopTimeout); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("stop: query service: %w", err)
		}
		if st.State == svc.Stopped {
			return nil
		}
		if !asked && st.State != svc.StopPending {
			if _, err := s.Control(svc.Stop); err != nil {
				return fmt.Errorf("stop: %w", err)
			}
			asked = true
		}
	}
	return errors.New("stop: the service did not stop in time")
}

// Uninstall stops and removes the service and its event-log source. Data is
// kept unless purge is true. VERIFY(WP2): uninstall is clean on a real node.
func Uninstall(opts Options, purge bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("uninstall: connect SCM: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		// Already absent; still remove the event source and data on purge.
		return cleanup(opts, purge)
	}
	if err != nil {
		return fmt.Errorf("uninstall: open service: %w", err)
	}
	defer s.Close()

	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("uninstall: stop service: %w", err)
		}
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("uninstall: delete service: %w", err)
	}
	return cleanup(opts, purge)
}

// cleanup removes the event-log source and, on purge, the data directory.
func cleanup(opts Options, purge bool) error {
	// Removal of a missing event source is fine; other errors are best-effort
	// and must never block uninstall.
	if err := eventlog.Remove(EventSource); err != nil &&
		!errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		_ = err
	}
	if purge {
		if err := os.RemoveAll(opts.DataDir); err != nil {
			return fmt.Errorf("uninstall: purge data dir: %w", err)
		}
	}
	return nil
}

// ensureDirs creates and restricts the protected directories, then verifies the
// ACLs that were applied (read-back) so a failed/partial hardening is detected
// rather than assumed (WP11). The logic lives behind the AclHardener seam so it
// is testable off Windows.
func ensureDirs(opts Options) error {
	return ensureDirsWithAcl(opts, realAcl{})
}

// serviceConfig builds the mgr service config.
func serviceConfig(opts Options) mgr.Config {
	return mgr.Config{
		DisplayName:      DisplayName,
		Description:      Description,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		DelayedAutoStart: true,
		ServiceStartName: "LocalSystem",
		Dependencies:     []string{"Tcpip", "Dnscache"},
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}
}

// recoveryActions restarts the service after 1, 5 then 15 minutes.
func recoveryActions() []mgr.RecoveryAction {
	return []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Minute},
	}
}
