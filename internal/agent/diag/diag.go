// Package diag runs read-only diagnostics (dsc-agent diagnose) over the D1-D7
// checks defined in the brief (WP10): LCM state, proxy sources, connectivity,
// encryption certificate, pending reboot, the DSC operational event log, and the
// agent self-check. Windows-specific sources (the proxy registry, the DSC
// operational log, disk space) are behind injectable readers so each check is
// unit-testable with fakes and verifiable only in the lab for the real thing.
package diag

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Status is the verdict of a single diagnostic check (WP10: ok|warn|fail|unknown).
type Status string

const (
	StatusOK      Status = "ok"
	StatusWarn    Status = "warn"
	StatusFail    Status = "fail"
	StatusUnknown Status = "unknown"
)

// Result is a single diagnostic check (WP10: { id, status, summary, details,
// duration_ms }).
type Result struct {
	ID         string `json:"id"`
	Status     Status `json:"status"`
	Summary    string `json:"summary"`
	Details    string `json:"details"`
	DurationMS int64  `json:"duration_ms"`
}

// Report is the full diagnostic document (WP10: one JSON document with checks).
type Report struct {
	CollectedAt time.Time `json:"collected_at"`
	Checks      []Result  `json:"checks"`
}

// Probe is one named diagnostic check.
type Probe func(ctx context.Context) (Result, error)

// Doer performs a single HTTP request. Both *http.Client and *netclient.Client
// satisfy it (the latter adds hardening); the connectivity and clock probes use
// it so the diagnostics reuse the hardened client without exposing its internals.
type Doer interface {
	Do(ctx context.Context, req *http.Request) (*http.Response, error)
}

// Diagnoser runs a set of named probes.
type Diagnoser struct {
	probes []namedProbe
}

type namedProbe struct {
	name  string
	probe Probe
}

// New returns a Diagnoser with no probes; use Add to register them.
func New() *Diagnoser {
	return &Diagnoser{}
}

// Add registers a named probe.
func (d *Diagnoser) Add(name string, p Probe) *Diagnoser {
	d.probes = append(d.probes, namedProbe{name: name, probe: p})
	return d
}

// Run executes every probe and collects the results. A returned error (or a
// probe panic) is a framework failure: the check is reported "unknown" with the
// error in Details, so a panic never aborts the whole diagnostic run.
func (d *Diagnoser) Run(ctx context.Context) Report {
	rep := Report{CollectedAt: time.Now().UTC()}
	for _, np := range d.probes {
		start := time.Now()
		res, err := func() (res Result, err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("probe panic: %v", r)
					res = Result{}
				}
			}()
			return np.probe(ctx)
		}()
		res.DurationMS = time.Since(start).Milliseconds()
		if err != nil {
			res = Result{ID: np.name, Status: StatusUnknown, Summary: "probe failed", Details: err.Error(), DurationMS: res.DurationMS}
		}
		if res.ID == "" {
			res.ID = np.name
		}
		if res.Status == "" {
			res.Status = deriveStatus(res)
		}
		rep.Checks = append(rep.Checks, res)
	}
	return rep
}

// deriveStatus infers a status when a probe did not set one explicitly.
func deriveStatus(r Result) Status {
	if r.Summary == "" && r.Details == "" {
		return StatusUnknown
	}
	return StatusOK
}

// JSON returns the report as a single JSON document (WP10).
func (r Report) JSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// String renders a Report as human-readable text. It is the fallback form; the
// command emits JSON (WP10). Kept for tests and for an operator reading a pipe.
func (r Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "diagnose collected at %s\n", r.CollectedAt.UTC().Format(time.RFC3339))
	for _, res := range r.Checks {
		fmt.Fprintf(&b, "%-8s %-8s %s", res.ID, res.Status, res.Summary)
		if res.Details != "" {
			fmt.Fprintf(&b, ": %s", res.Details)
		}
		fmt.Fprintf(&b, " (%dms)\n", res.DurationMS)
	}
	return b.String()
}
