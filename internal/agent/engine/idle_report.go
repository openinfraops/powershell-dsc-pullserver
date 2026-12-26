package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/report"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
)

// The server shows a report in the DSC reports of the node, and updates the node
// from it, when StatusData has an entry with MetaData. A refresh that applied
// nothing has nothing to show, so its report leaves StatusData empty, like the LCM:
// the server only notes that the node is alive. The entry is still sent when it
// tells the server something new.

// fullReportEvery is how often an idle node sends its entry again even when nothing
// changed. It repairs a server that lost what it knew of the node (restored
// database); a consistency check does the same more often when it is enabled.
const fullReportEvery = 24 * time.Hour

// withoutKnownEntry removes the entry of a refresh that applied nothing when the
// server already has the same outcome.
func (e *Engine) withoutKnownEntry(st *state.State, rep report.WireReport) report.WireReport {
	age := e.Now().Sub(st.ReportedAt)
	if age < 0 || age >= fullReportEvery || st.ReportedOutcome == "" || st.ReportedOutcome != outcomeDigest(st.AgentID, rep) {
		return rep
	}
	rep.StatusData = []string{}
	return rep
}

// noteReported records what the server knows after a report with an entry was sent.
// After an error the server may have it or not: the outcome is unknown and the next
// report carries its entry.
func (e *Engine) noteReported(st *state.State, rep report.WireReport, err error) {
	if len(rep.StatusData) == 0 {
		return
	}
	st.ReportedOutcome, st.ReportedAt = "", time.Time{}
	if err == nil {
		st.ReportedOutcome, st.ReportedAt = outcomeDigest(st.AgentID, rep), e.Now()
	}
}

// outcomeDigest identifies what a report says of the node: everything but the run
// itself (job, dates, operation), the resource lists and the one-time events.
func outcomeDigest(agentID string, rep report.WireReport) string {
	var checksum any
	if entry, err := report.DecodeStatusEntry(rep.StatusData); err == nil && entry != nil {
		checksum = entry["CurrentChecksum"]
	}
	markers := slices.DeleteFunc(slices.Clone(rep.AdditionalData), func(kv report.KeyValue) bool {
		return kv.Key == report.MarkerEvent
	})
	// Only strings, a bool and lists of them: this cannot fail.
	data, _ := json.Marshal([]any{agentID, rep.Status, rep.RebootRequested, checksum, rep.Errors, markers})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
