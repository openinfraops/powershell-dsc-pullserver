// Package health defines the health-facts model (schema 1) and the Transport
// interface; the only implementation is currently a no-op (WP10).
package health

import (
	"context"
	"time"
)

// SchemaVersion is the health-facts schema version.
const SchemaVersion = 1

// Facts is a snapshot of the agent's health at a point in time. It is what the
// agent reports to the server (or an operator) so the node's health can be
// assessed without inspecting a live LCM.
type Facts struct {
	// SchemaVersion identifies the facts format.
	SchemaVersion int `json:"schema_version"`
	// AgentID is the node's id.
	AgentID string `json:"agent_id"`
	// CollectedAt is when the facts were gathered (UTC RFC3339).
	CollectedAt string `json:"collected_at"`
	// LCMReachable reports whether the local LCM responded.
	LCMReachable bool `json:"lcm_reachable"`
	// LCMConfigurationMode is the current LCM mode (empty if unreachable).
	LCMConfigurationMode string `json:"lcm_configuration_mode"`
	// ServerReachable reports whether the pull server responded to a read.
	ServerReachable bool `json:"server_reachable"`
	// CertificateValid reports whether the agent certificate is valid/unexpired.
	CertificateValid bool `json:"certificate_valid"`
	// PendingReboot reports a pending OS reboot.
	PendingReboot bool `json:"pending_reboot"`
	// LastRun is the most recent engine run result.
	LastRun string `json:"last_run"`
	// Errors are non-fatal warnings gathered while collecting facts.
	Errors []string `json:"errors"`
}

// Transport sends Facts from the agent to the server. It is the only extension
// point for health reporting so a future WP can add a real delivery mechanism.
type Transport interface {
	// Send delivers the facts; it must be safe to call with a zero Facts.
	Send(ctx context.Context, f Facts) error
}

// NoopTransport is the default Transport: it does nothing. It satisfies the
// interface so the model and flow can be tested without a real backend.
type NoopTransport struct{}

// Send is a no-op.
func (NoopTransport) Send(ctx context.Context, f Facts) error {
	return nil
}

// Collector gathers Facts from the available probes. It is independent of the
// Transport so the two can vary.
type Collector struct {
	// Now is injectable for tests.
	Now func() time.Time
	// Probe returns the facts; when nil a "degraded" default is produced.
	Probe func(ctx context.Context) Facts
}

// NewCollector returns a Collector with the real clock.
func NewCollector() *Collector {
	return &Collector{Now: time.Now}
}

// Collect produces facts using Probe, falling back to a zero Facts when Probe is
// nil. It stamps CollectedAt and the schema version.
func (c *Collector) Collect(ctx context.Context) Facts {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	f := Facts{}
	if c.Probe != nil {
		f = c.Probe(ctx)
	}
	f.SchemaVersion = SchemaVersion
	f.CollectedAt = now().UTC().Format(time.RFC3339)
	if f.Errors == nil {
		f.Errors = []string{}
	}
	return f
}

// Report collects and sends facts via the transport.
func (c *Collector) Report(ctx context.Context, t Transport) error {
	f := c.Collect(ctx)
	if t == nil {
		return nil
	}
	return t.Send(ctx, f)
}

// Default returns the schema-1 zero Facts.
func Default() Facts {
	return Facts{SchemaVersion: SchemaVersion, Errors: []string{}}
}
