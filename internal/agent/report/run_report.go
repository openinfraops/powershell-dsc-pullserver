package report

import "time"

// Markers of the agent in the AdditionalData of a report.
const (
	MarkerAgent     = "DscAgent"          // the agent version, in every report
	MarkerEvent     = "DscAgentEvent"     // a one-time event
	MarkerWarning   = "DscAgentWarning"   // something the operator should look at
	MarkerIntegrity = "DscAgentIntegrity" // a stored MOF that is not trusted
)

// Values of the markers.
const (
	EventSwitch          = "lcm-to-agent-switch"
	WarnUnknownStatus    = "unknown-action-status"
	WarnMultipleConfigs  = "multiple-configurations-unsupported"
	WarnRebootLoop       = "reboot-loop"
	WarnHistory          = "dsc-history-unreadable"
	OperationRefresh     = "Initial"
	OperationConsistency = "Consistency"
)

// RunInput is what a run gives to its report. It holds plain values: this package does
// not know the state of the agent.
type RunInput struct {
	JobID         string
	OperationType string // OperationRefresh or OperationConsistency
	Start, End    time.Time
	// OK is the wire status: Success or Failure.
	OK bool
	// Reboot is set while a reboot that an apply of the agent asked for is awaited.
	Reboot bool
	// Errors are escaped texts.
	Errors []string
	// Entry is the StatusData of the report; nil when nothing was ever applied.
	Entry StatusEntry
	// EntryChecksum is its CurrentChecksum: the attempted or the recorded checksum.
	EntryChecksum string
	// AppliedChecksum is the recorded checksum.
	AppliedChecksum string
	// Warnings and Integrity are values of the markers of the same name.
	Warnings  []string
	Integrity []string
	// AgentVersion is the value of the DscAgent marker.
	AgentVersion string
	// FirstReport adds the lcm-to-agent-switch event.
	FirstReport bool
}

// NewRunReport builds the report of a run.
func NewRunReport(in RunInput) WireReport {
	res := Result{JobId: in.JobID, OperationType: in.OperationType, Status: StatusFailed, RebootRequested: in.Reboot, Errors: in.Errors}
	if in.OK {
		res.Status = StatusSuccess
	}
	mark := func(key string, values ...string) {
		for _, v := range values {
			res.AdditionalData = append(res.AdditionalData, KeyValue{Key: key, Value: v})
		}
	}
	mark(MarkerWarning, in.Warnings...)
	mark(MarkerIntegrity, in.Integrity...)
	if in.Entry != nil {
		data, err := encodeStatusEntry(in.Entry, res.Status, in.EntryChecksum, in.Reboot)
		if err != nil {
			res.Status = StatusFailed
		}
		res.StatusData = data
	}
	mark(MarkerAgent, in.AgentVersion)
	if in.FirstReport {
		mark(MarkerEvent, EventSwitch)
	}
	return Map(res, "", in.AppliedChecksum, in.Start, in.End)
}
