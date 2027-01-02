package store

import (
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// TestResolveDriftConfig_Precedence verifies that the database (dsc_settings) is
// the authoritative source for drift knobs, falling back to config.json, then to
// the built-in defaults when a knob is not configured (NULL).
func TestResolveDriftConfig_Precedence(t *testing.T) {
	// config.json provides values for every knob.
	cfg := config.HTTPConfig{
		EnableDriftDetection:       true,
		DriftDetectionIntervalMins: 10,
		DriftTransitionThreshold:   3,
		DriftPeriodHours:           48,
		DriftAlertRepeatMinutes:    120,
		DriftMaxResourcesPerReport: 250,
	}

	// 1. All database knobs NULL → everything falls back to config.json.
	s := DscSettings{}
	got := ResolveDriftConfig(s, cfg)
	if !got.Enabled || got.Interval != 10*time.Minute || got.Threshold != 3 || got.Period != 48*time.Hour || got.Repeat != 120*time.Minute {
		t.Fatalf("unexpected fallback-to-config result: %+v", got)
	}
	if got.MaxResourcesPerReport != 250 {
		t.Fatalf("max resources = %d, want 250", got.MaxResourcesPerReport)
	}

	// 2. Database overrides a knob, even with a zero/negative value that would be
	// ignored if it came from config.json. Explicit DB values always win.
	zero := 0
	falseVal := false
	s.DriftEnabled = &falseVal
	s.DriftTransitionThreshold = &zero
	got = ResolveDriftConfig(s, cfg)
	if got.Enabled {
		t.Fatalf("expected DB false to win over config true")
	}
	if got.Threshold != 0 {
		t.Fatalf("expected DB threshold 0 to win over config 3, got %d", got.Threshold)
	}
	// Interval/period/repeat were not explicitly set in DB → still from config.json.
	if got.Interval != 10*time.Minute || got.Period != 48*time.Hour || got.Repeat != 120*time.Minute {
		t.Fatalf("unexpected partial override result: %+v", got)
	}
	// The database value wins for the resource cap when explicitly set.
	cap := 42
	s.DriftMaxResourcesPerReport = &cap
	got = ResolveDriftConfig(s, cfg)
	if got.MaxResourcesPerReport != 42 {
		t.Fatalf("max resources = %d, want DB value 42", got.MaxResourcesPerReport)
	}
}

// TestResolveDriftConfig_Defaults verifies that empty config.json + no DB override
// produce the built-in defaults.
func TestResolveDriftConfig_Defaults(t *testing.T) {
	got := ResolveDriftConfig(DscSettings{}, config.HTTPConfig{})
	if got.Enabled {
		t.Fatalf("drift should be disabled by default")
	}
	if got.Interval != DefaultDriftDetectionInterval {
		t.Fatalf("interval = %v, want %v", got.Interval, DefaultDriftDetectionInterval)
	}
	if got.Threshold != DefaultDriftTransitionThreshold {
		t.Fatalf("threshold = %d, want %d", got.Threshold, DefaultDriftTransitionThreshold)
	}
	if got.Period != DefaultDriftPeriod {
		t.Fatalf("period = %v, want %v", got.Period, DefaultDriftPeriod)
	}
	if got.Repeat != DefaultDriftAlertRepeat {
		t.Fatalf("repeat = %v, want %v", got.Repeat, DefaultDriftAlertRepeat)
	}
	if got.MaxResourcesPerReport != DefaultDriftMaxResourcesPerReport {
		t.Fatalf("max resources = %d, want %d", got.MaxResourcesPerReport, DefaultDriftMaxResourcesPerReport)
	}
}
