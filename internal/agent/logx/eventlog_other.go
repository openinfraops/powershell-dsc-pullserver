//go:build !windows

package logx

// nopEventSink discards events off Windows (there is no Linux agent).
type nopEventSink struct{}

// NewEventSink returns a no-op sink off Windows.
func NewEventSink(source string) (EventSink, error) { return nopEventSink{}, nil }

// Log discards the event.
func (nopEventSink) Log(uint32, Level, string) {}
