package logs

import (
	"fmt"
	"log/slog"
)

// logger is the active structured logger (OPT4/F25). It is built by SetupSlog
// from the configuration (level + format) and used by the Debugf/Infof/Warnf/
// Errorf helpers. slog.SetDefault also routes the global slog.Debug/Info/Warn/
// Error calls through the same handler.
var logger = slog.Default()

// CurrentSlog returns the package logger (the one used by Debugf/Infof/Warnf/
// Errorf). Tests use it to remember the logger before temporarily replacing it
// via SetupSlog, and restore it afterwards with SetSlog.
func CurrentSlog() *slog.Logger { return logger }

// SetSlog installs a package logger and sets it as slog's default. It is the
// inverse of capturing CurrentSlog before a test override, and is only intended
// for tests to restore shared logger state that SetupSlog mutated.
func SetSlog(l *slog.Logger) {
	logger = l
	slog.SetDefault(l)
}

// Debugf writes a debug-level line, but only when log_level is "debug". It is the
// escape hatch for the hot per-poll paths (OPT4/F19): previously these lines were
// written on every request at normal level.
func Debugf(format string, args ...any) {
	logger.Debug(fmt.Sprintf(format, args...))
}

// Infof writes an info-level line (the default; always written unless the level
// is warn/error).
func Infof(format string, args ...any) {
	logger.Info(fmt.Sprintf(format, args...))
}

// Warnf writes a warning-level line (refusals, degraded states).
func Warnf(format string, args ...any) {
	logger.Warn(fmt.Sprintf(format, args...))
}

// Errorf writes an error-level line (failures an operator must act on).
func Errorf(format string, args ...any) {
	logger.Error(fmt.Sprintf(format, args...))
}
