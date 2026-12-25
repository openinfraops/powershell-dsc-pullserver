package logx

// EventID is the ID of an event in the Windows Application log, source DscAgent. The
// table is documented in doc/agent/README.md; a test compares both.
type EventID uint32

// The fixed event IDs (brief 7.5).
const (
	EventServiceStarted    EventID = 1000
	EventServiceStopped    EventID = 1001
	EventEnrolmentSuccess  EventID = 1100
	EventEnrolmentFailed   EventID = 1101
	EventApplied           EventID = 1200
	EventApplyFailed       EventID = 1201
	EventDrift             EventID = 1202
	EventApplyStarted      EventID = 1203
	EventRebootRequested   EventID = 1300
	EventRebootPerformed   EventID = 1301
	EventLcmNotNeutral     EventID = 1400
	EventCertRotated       EventID = 1500
	EventCertProblem       EventID = 1501
	EventServerUnreachable EventID = 1600
	EventIntegrity         EventID = 1700
	EventOther             EventID = 1900
)

// EventIDs lists every event ID, in order.
func EventIDs() []EventID {
	return []EventID{
		EventServiceStarted, EventServiceStopped, EventEnrolmentSuccess, EventEnrolmentFailed,
		EventApplied, EventApplyFailed, EventDrift, EventApplyStarted, EventRebootRequested, EventRebootPerformed,
		EventLcmNotNeutral, EventCertRotated, EventCertProblem, EventServerUnreachable,
		EventIntegrity, EventOther,
	}
}
