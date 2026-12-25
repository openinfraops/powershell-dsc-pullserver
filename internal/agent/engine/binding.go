package engine

import (
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// Which configuration this node follows, and how it changes.

// boundName returns the configuration that the node follows, or "" before the first
// answer of the server.
func boundName(st *state.State) string {
	if len(st.ConfigNames) != 1 {
		return ""
	}
	return st.ConfigNames[0]
}

// recordedChecksum returns the applied checksum of that configuration, or "".
func recordedChecksum(st *state.State) string {
	return st.Configs[boundName(st)].Checksum
}

// currentStatuses is what the node tells the server. Once a configuration is applied it
// sends the checksum without a name, like the LCM: the server compares it with the
// configuration that is bound to the node now. With a name it would answer about that
// name only, and a node bound to another configuration would never know. Before that
// the list is empty and not null: the server then names every bound configuration.
func (e *Engine) currentStatuses(st state.State) []ClientStatus {
	checksum := recordedChecksum(&st)
	if checksum == "" {
		return []ClientStatus{}
	}
	return []ClientStatus{{Checksum: checksum, ChecksumAlgorithm: "SHA-256"}}
}

// bind takes the name in the answer of the server. The node goes on following its applied
// configuration until the new one is applied (see recordApplied): if the new one cannot
// be downloaded or fails, drift is still checked and corrected against the former one,
// and the next refresh tries the switch again. An "OK" for another name changes
// nothing: a node in maintenance or behind a closed gate gets one.
func (e *Engine) bind(st *state.State, d ActionDetail) {
	former := boundName(st)
	if d.ConfigurationName == former || recordedChecksum(st) == "" {
		track(st, d.ConfigurationName)
		return
	}
	// The entry of the new one is kept between two tries: it counts the reboots.
	for name := range st.Configs {
		if name != former && name != d.ConfigurationName {
			delete(st.Configs, name)
		}
	}
	if e.shouldApply(d) {
		e.info("pull", "the server assigned another configuration", map[string]any{
			"config_name": d.ConfigurationName, "previous_config_name": former, "previous_checksum": recordedChecksum(st),
		})
	}
}

// track makes name the only configuration of the state. The files of the others are not
// deleted here.
func track(st *state.State, name string) {
	st.ConfigNames = []string{name}
	for n := range st.Configs {
		if n != name {
			delete(st.Configs, n)
		}
	}
}

// The reasons of an execution.
const (
	reasonServer = "server" // the server asked for it
	reasonDrift  = "drift"
	reasonReboot = "after_reboot"
	reasonRepair = "integrity_repair"
)

// execution is the trace of one apply: which configuration, with which content, why, and
// in place of which one. It is written when Start-DscConfiguration is about to start and
// again with the result, in the log file and in the Windows event log.
type execution struct {
	e      *Engine
	fields map[string]any
	done   bool
}

func (e *Engine) newExecution(st *state.State, name, checksum, jobID, reason string) *execution {
	f := map[string]any{"config_name": name, "checksum": checksum, "job_id": jobID, "reason": reason}
	if former := recordedChecksum(st); former != "" && (former != checksum || boundName(st) != name) {
		f["previous_config_name"], f["previous_checksum"] = boundName(st), former
	}
	return &execution{e: e, fields: f}
}

func (x *execution) started() {
	x.e.event(logx.EventApplyStarted, logx.LevelInfo, "apply", "configuration execution started", x.fields)
}

// ended logs the result, once; a failure before the start is logged too.
func (x *execution) ended(err error) {
	if x.done {
		return
	}
	x.done = true
	if err == nil {
		x.e.event(logx.EventApplied, logx.LevelInfo, "apply", "configuration applied", x.fields)
		return
	}
	x.fields["error"] = logx.Escape(err.Error())
	x.e.event(logx.EventApplyFailed, logx.LevelError, "apply", "apply failed", x.fields)
}
