package lcm

import (
	"encoding/json"
	"testing"
)

// TestDefault validates the neutral model defaults.
func TestDefault(t *testing.T) {
	d := Default()
	if d.ConfigurationMode != "ApplyAndMonitor" {
		t.Fatalf("mode = %q", d.ConfigurationMode)
	}
	if d.RefreshMode != "Pull" {
		t.Fatalf("refresh = %q", d.RefreshMode)
	}
	if d.RefreshIntervalMinutes != 30 || d.ConsistencyIntervalMinutes != 15 {
		t.Fatalf("intervals = %d/%d", d.RefreshIntervalMinutes, d.ConsistencyIntervalMinutes)
	}
}

func TestValidMode(t *testing.T) {
	for _, m := range []string{"ApplyOnly", "ApplyAndMonitor", "ApplyAndAutoCorrect"} {
		if !ValidMode(m) {
			t.Fatalf("ValidMode(%q) = false", m)
		}
	}
	if ValidMode("ApplyAndMonitorX") {
		t.Fatalf("ValidMode should be false for unknown mode")
	}
}

func TestNeutralisedModeConstant(t *testing.T) {
	if NeutralisedMode != "ApplyOnly" {
		t.Fatalf("NeutralisedMode = %q, want ApplyOnly", NeutralisedMode)
	}
}

// TestSettingsRoundTrip ensures the JSON model round-trips (used by the config
// show command).
func TestSettingsRoundTrip(t *testing.T) {
	orig := Settings{
		ConfigurationMode:          "ApplyAndMonitor",
		RefreshMode:                "Pull",
		RefreshIntervalMinutes:     30,
		ConsistencyIntervalMinutes: 15,
		RebootNodeIfNeeded:         true,
	}
	data, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got Settings
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.ConfigurationMode != orig.ConfigurationMode || got.RefreshMode != orig.RefreshMode {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

// neutral is an LCM as set-lcm-agent-mode.ps1 leaves it; the LCM prints PUSH.
func neutral() Settings {
	return Settings{RefreshMode: "PUSH", ConfigurationMode: "ApplyOnly", ActionAfterReboot: "StopConfiguration", CertificateID: "t"}
}

func TestIsNeutral(t *testing.T) {
	if !IsNeutral(neutral()) {
		t.Fatal("the neutral settings are not neutral")
	}
	web := []WebManager{{Name: "p", ServerURL: "https://p"}}
	for name, change := range map[string]func(*Settings){
		"pull":             func(s *Settings) { s.RefreshMode = "Pull" },
		"monitor":          func(s *Settings) { s.ConfigurationMode = "ApplyAndMonitor" },
		"reboots":          func(s *Settings) { s.RebootNodeIfNeeded = true },
		"resumes":          func(s *Settings) { s.ActionAfterReboot = "ContinueConfiguration" },
		"download manager": func(s *Settings) { s.DownloadManagers = web },
		"module manager":   func(s *Settings) { s.ModuleManagers = web },
		"report manager":   func(s *Settings) { s.ReportManagers = web },
		"file share":       func(s *Settings) { s.NotRestorable = []string{"download manager [ConfigurationRepositoryShare]S"} },
	} {
		s := neutral()
		change(&s)
		if IsNeutral(s) {
			t.Errorf("%s: want not neutral", name)
		}
	}
}

// TestIsNeutralRejectsEmpty: an empty value means "not read", never "neutral".
func TestIsNeutralRejectsEmpty(t *testing.T) {
	for name, change := range map[string]func(*Settings){
		"everything":        func(s *Settings) { *s = Settings{} },
		"RefreshMode":       func(s *Settings) { s.RefreshMode = "" },
		"ConfigurationMode": func(s *Settings) { s.ConfigurationMode = "" },
		"ActionAfterReboot": func(s *Settings) { s.ActionAfterReboot = "" },
	} {
		s := neutral()
		change(&s)
		if IsNeutral(s) {
			t.Errorf("empty %s: want not neutral", name)
		}
	}
}

func TestSettingsFromJSON(t *testing.T) {
	v := map[string]any{
		"AgentId": "11111111-1111-1111-1111-111111111111", "ConfigurationMode": "ApplyOnly", "RefreshMode": "Push",
		"RefreshIntervalMinutes": float64(30), "StatusRetentionTimeInDays": float64(10),
		"DownloadManagers": []any{map[string]any{"Name": "P", "ServerURL": "https://p", "ConfigurationNames": []any{"App"}}},
	}
	got, err := settingsFromJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	if got.AgentId != "11111111-1111-1111-1111-111111111111" || got.RefreshIntervalMinutes != 30 || got.StatusRetentionTimeInDays != 10 {
		t.Fatalf("settings = %+v", got)
	}
	if len(got.DownloadManagers) != 1 || got.DownloadManagers[0].ConfigurationNames[0] != "App" {
		t.Fatalf("managers = %+v", got.DownloadManagers)
	}
	v["RebootNodeIfNeeded"] = "no"
	if _, err := settingsFromJSON(v); err == nil {
		t.Fatal("a field of the wrong type must be an error")
	}
	if _, err := settingsFromJSON(map[string]any{"RefreshMode": "Push"}); err == nil {
		t.Fatal("a missing ConfigurationMode must be an error")
	}
}
