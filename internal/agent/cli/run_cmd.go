package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/engine"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/installer"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/sched"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/svc"
)

// runServiceCommand runs as the Windows service (the binary is invoked by the
// service control manager with the "run" argument).
func (a *App) runServiceCommand(args []string) int {
	err := svc.Run(installer.ServiceName, func(ctx context.Context) error {
		return a.runService(ctx)
	}, a.logServiceFailure)
	if err != nil {
		a.errorf("run: %v", err)
		return 1
	}
	return 0
}

// logServiceFailure logs why the run loop ended by itself. Windows then runs the
// recovery actions of the service.
func (a *App) logServiceFailure(cause error) {
	if cause == nil {
		cause = errors.New("the run loop ended without a stop request")
	}
	logger, closeLogger, err := a.newLogger()
	if err != nil {
		return
	}
	defer closeLogger()
	logger.Error("svc", "service failed", map[string]any{"error": logx.Escape(cause.Error())})
}

// runService is the service loop. WP7 wires the engine cycle (pull, download,
// apply, report) driven by the scheduler. The service never changes the LCM: it
// checks it before registering and before every cycle, and does nothing while it is
// not neutral (F5).
func (a *App) runService(ctx context.Context) error {
	logger, closeLogger, err := a.newLogger()
	if err != nil {
		fmt.Fprintf(a.Stderr, "run: cannot init logger: %v\n", err)
		return err
	}
	defer closeLogger()

	logger.Event(logx.EventServiceStarted, logx.LevelInfo, "svc", "service started", nil)

	// Ensure enrolment before running any cycle (F1, §7.2). The service retries
	// while a pending key exists; once enrolled it never registers again.
	if err := a.waitEnrolled(ctx, logger); err != nil {
		logger.Error("svc", "enrolment never completed", map[string]any{"error": err.Error()})
		return err
	}

	// Build the run dependencies from the config and state file.
	engine, err := a.newEngine(logger)
	if err != nil {
		logger.Error("svc", "run: build engine", map[string]any{"error": err.Error()})
		return err
	}

	// After a reboot the stored configuration comes first, before any refresh (F11).
	// When the LCM is not neutral yet, the first cycle that runs does it.
	a.resumeAfterReboot(ctx, engine, logger)

	// Drive refresh and consistency cycles with ONE scheduler so they share a
	// single process-wide run lock and never apply concurrently (review F7). The
	// policy is re-read from the config before each run so changes take effect at
	// the next cycle, not only at service start.
	sch := sched.New()
	sch.SetClock(time.Now, time.Now().UnixNano())

	refreshJob := sched.Job{
		Name:     "refresh",
		Interval: time.Duration(engine.Config.Policy.RefreshIntervalMinutes) * time.Minute,
		Timeout:  engine.RunTimeout(),
		Jitter:   refreshJitter,
	}
	consistJob := sched.Job{
		Name:     "consistency",
		Interval: time.Duration(engine.Config.Policy.ConsistencyIntervalMinutes) * time.Minute,
		Timeout:  engine.RunTimeout(),
		Jitter:   refreshJitter,
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = sch.Run(ctx, refreshJob, a.guarded(logger, func(ctx context.Context) error {
			a.reloadPolicy(engine, logger)
			return a.refresh(ctx, engine, logger)
		}))
	}()

	// ApplyOnly never runs a consistency check (WP5 / review F7).
	if engine.Config.Policy.ConfigurationMode != "ApplyOnly" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sch.Run(ctx, consistJob, a.guarded(logger, func(ctx context.Context) error {
				a.reloadPolicy(engine, logger)
				return engine.RunConsistency(ctx)
			}))
		}()
	}

	<-ctx.Done()
	wg.Wait()
	logger.Event(logx.EventServiceStopped, logx.LevelInfo, "svc", "service stopped", nil)
	return nil
}

// resumeExtra is the time a resume can wait for a busy LCM on top of a normal run.
const resumeExtra = 10 * time.Minute

func (a *App) resumeAfterReboot(ctx context.Context, eng *engine.Engine, logger *logx.Logger) {
	rctx, cancel := context.WithTimeout(ctx, eng.RunTimeout()+resumeExtra)
	defer cancel()
	if err := a.guarded(logger, eng.ResumeAfterReboot)(rctx); err != nil {
		logger.Warn("svc", "resume after the reboot failed", map[string]any{"error": logx.Escape(err.Error())})
	}
}

// reloadPolicy re-reads the config into the engine so a changed policy (mode,
// intervals, reboot flag) takes effect at the next cycle without a restart
// (review F7). A reload failure is logged and the previous policy is kept.
func (a *App) reloadPolicy(eng *engine.Engine, logger *logx.Logger) {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		logger.Warn("svc", "policy reload failed; using previous policy", map[string]any{"error": err.Error()})
		return
	}
	eng.Config = cfg
}

// refreshJitter spreads many agents away from a synchronized first tick.
const refreshJitter = 90 * time.Second

// newLogger builds the file + event-log logger for the run loop. Logging is
// best-effort: if the log directory is unusable the service degrades to the
// event log and reports the problem in status.
func (a *App) newLogger() (*logx.Logger, func(), error) {
	cfg := config.Default()
	if c, err := config.Load(a.ConfigPath); err == nil {
		cfg = c
	}
	logDir := filepath.Join(filepath.Dir(a.ConfigPath), "logs")
	var w io.Writer
	var closeFn func()
	rw, err := logx.NewRotatingWriter(filepath.Join(logDir, "agent.log"), int64(cfg.LogMaxMB)*1024*1024, cfg.LogFiles)
	if err != nil {
		// Logging must never stop the service (brief §7.5): fall back to the event
		// log with a no-op file writer and record the problem for `status`.
		a.LogProblem = "log directory unusable: " + err.Error()
		w = io.Discard
		closeFn = func() {}
	} else {
		w = rw
		closeFn = func() { _ = rw.Close() }
	}
	if a.Echo != nil {
		w = io.MultiWriter(w, a.Echo)
	}
	sink, _ := logx.NewEventSink(installer.EventSource) // best-effort
	l := logx.New(w, logx.ParseLevel(cfg.LogLevel), sink)
	return l, closeFn, nil
}
