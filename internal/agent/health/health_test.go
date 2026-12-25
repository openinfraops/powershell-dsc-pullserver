package health

import (
	"context"
	"testing"
	"time"
)

func TestDefault(t *testing.T) {
	d := Default()
	if d.SchemaVersion != SchemaVersion {
		t.Fatalf("schema = %d, want %d", d.SchemaVersion, SchemaVersion)
	}
	if d.Errors == nil {
		t.Fatalf("Errors must be initialized (not nil)")
	}
}

func TestCollectStamps(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	c := &Collector{Now: func() time.Time { return now }}
	c.Probe = func(ctx context.Context) Facts {
		return Facts{AgentID: "a1", LCMReachable: true}
	}
	f := c.Collect(context.Background())
	if f.SchemaVersion != SchemaVersion {
		t.Fatalf("schema = %d", f.SchemaVersion)
	}
	if f.CollectedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("collected_at = %q", f.CollectedAt)
	}
	if f.AgentID != "a1" || !f.LCMReachable {
		t.Fatalf("facts = %+v", f)
	}
}

func TestCollectWithNilProbe(t *testing.T) {
	c := NewCollector()
	f := c.Collect(context.Background())
	if f.SchemaVersion != SchemaVersion {
		t.Fatalf("schema = %d", f.SchemaVersion)
	}
	if f.Errors == nil {
		t.Fatalf("Errors must not be nil")
	}
}

func TestNoopTransport(t *testing.T) {
	var t2 Transport = NoopTransport{}
	if err := t2.Send(context.Background(), Default()); err != nil {
		t.Fatalf("noop send: %v", err)
	}
}

func TestReportNilTransportIsNoop(t *testing.T) {
	c := NewCollector()
	if err := c.Report(context.Background(), nil); err != nil {
		t.Fatalf("report with nil transport: %v", err)
	}
}

// fakeTransport records the facts it was asked to send.
type fakeTransport struct {
	f Facts
}

func (f *fakeTransport) Send(ctx context.Context, facts Facts) error {
	f.f = facts
	return nil
}

func TestReportSends(t *testing.T) {
	ft := &fakeTransport{}
	c := NewCollector()
	c.Probe = func(ctx context.Context) Facts {
		return Facts{AgentID: "a1", PendingReboot: true}
	}
	if err := c.Report(context.Background(), ft); err != nil {
		t.Fatalf("report: %v", err)
	}
	if ft.f.AgentID != "a1" || !ft.f.PendingReboot {
		t.Fatalf("sent facts = %+v", ft.f)
	}
	if ft.f.SchemaVersion != SchemaVersion {
		t.Fatalf("sent schema = %d", ft.f.SchemaVersion)
	}
}
