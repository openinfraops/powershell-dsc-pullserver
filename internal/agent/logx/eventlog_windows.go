//go:build windows

package logx

import (
	"fmt"

	"golang.org/x/sys/windows/svc/eventlog"
)

// eventLogSink writes to the Application event log under the DscAgent source.
// The source must be registered first (done by the installer, WP2); if it is
// not, eventlog.Open fails and the caller degrades to file-only logging.
type eventLogSink struct {
	l *eventlog.Log
}

// NewEventSink opens the DscAgent Application event-log source.
func NewEventSink(source string) (EventSink, error) {
	l, err := eventlog.Open(source)
	if err != nil {
		return nil, fmt.Errorf("logx: open event log source %q: %w", source, err)
	}
	return &eventLogSink{l: l}, nil
}

// Log writes one event at the given severity. eventlog.Write errors are
// best-effort and never returned (the service must keep running).
func (e *eventLogSink) Log(eventID uint32, level Level, message string) {
	switch level {
	case LevelError:
		_ = e.l.Error(eventID, message)
	case LevelWarn:
		_ = e.l.Warning(eventID, message)
	default:
		_ = e.l.Info(eventID, message)
	}
}
