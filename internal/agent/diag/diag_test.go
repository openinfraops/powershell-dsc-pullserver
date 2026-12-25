package diag

import (
	"context"
	"strings"
	"testing"
)

func TestRunCollectsResults(t *testing.T) {
	d := New()
	d.Add("D1", func(ctx context.Context) (Result, error) {
		return Result{ID: "D1", Status: StatusOK, Summary: "ok", Details: "d"}, nil
	})
	d.Add("D2", func(ctx context.Context) (Result, error) {
		return Result{ID: "D2", Status: StatusFail, Summary: "boom", Details: "err"}, nil
	})
	d.Add("D3", func(ctx context.Context) (Result, error) {
		return Result{ID: "D3"}, nil
	})
	rep := d.Run(context.Background())
	if len(rep.Checks) != 3 {
		t.Fatalf("checks = %d, want 3", len(rep.Checks))
	}
	if rep.Checks[0].Status != StatusOK {
		t.Fatalf("D1 status = %q", rep.Checks[0].Status)
	}
	if rep.Checks[1].Status != StatusFail {
		t.Fatalf("D2 status = %q", rep.Checks[1].Status)
	}
	if rep.Checks[2].Status != StatusUnknown {
		t.Fatalf("D3 (empty) status = %q, want unknown", rep.Checks[2].Status)
	}
	if rep.Checks[0].DurationMS < 0 {
		t.Fatalf("duration_ms must be set, got %d", rep.Checks[0].DurationMS)
	}
}

func TestRunRecoversPanic(t *testing.T) {
	d := New()
	d.Add("D1", func(ctx context.Context) (Result, error) {
		panic("ugh")
	})
	rep := d.Run(context.Background())
	if len(rep.Checks) != 1 {
		t.Fatalf("checks = %d", len(rep.Checks))
	}
	if rep.Checks[0].Status != StatusUnknown {
		t.Fatalf("panic status = %q", rep.Checks[0].Status)
	}
	if !strings.Contains(rep.Checks[0].Details, "probe panic") {
		t.Fatalf("panic details = %q", rep.Checks[0].Details)
	}
}

func TestRunUsesProbeNameAsID(t *testing.T) {
	d := New()
	d.Add("D7", func(ctx context.Context) (Result, error) {
		return Result{Status: StatusOK, Summary: "s"}, nil
	})
	rep := d.Run(context.Background())
	if rep.Checks[0].ID != "D7" {
		t.Fatalf("id = %q, want D7", rep.Checks[0].ID)
	}
}

func TestReportJSON(t *testing.T) {
	d := New()
	d.Add("D1", func(ctx context.Context) (Result, error) {
		return Result{ID: "D1", Status: StatusOK, Summary: "ok"}, nil
	})
	rep := d.Run(context.Background())
	data, err := rep.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if !strings.Contains(string(data), `"id": "D1"`) || !strings.Contains(string(data), `"status": "ok"`) {
		t.Fatalf("JSON missing fields: %s", data)
	}
}

func TestReportString(t *testing.T) {
	d := New()
	d.Add("D1", func(ctx context.Context) (Result, error) {
		return Result{ID: "D1", Status: StatusOK, Summary: "ok", Details: "detail"}, nil
	})
	s := d.Run(context.Background()).String()
	if !strings.Contains(s, "D1") || !strings.Contains(s, "ok") {
		t.Fatalf("string missing D1/ok: %s", s)
	}
}
