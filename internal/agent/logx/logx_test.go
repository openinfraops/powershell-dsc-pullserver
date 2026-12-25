package logx

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedactionHidesSecretValues(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, LevelDebug, nil)
	l.Log(LevelInfo, "dscpm", "register", Fields{"token": "SECRETVALUE", "url": "https://x"})
	out := buf.String()
	if strings.Contains(out, "SECRETVALUE") {
		t.Fatalf("log leaked a secret value: %s", out)
	}
	if !strings.Contains(out, "***") {
		t.Fatalf("log did not redact the secret: %s", out)
	}
}

func TestControlCharsStripped(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, LevelDebug, nil)
	l.Log(LevelInfo, "engine", "apply", Fields{"message": "hostile\x01\x02server\nname"})
	out := buf.String()
	if strings.Contains(out, "\x01") || strings.Contains(out, "\x02") {
		t.Fatalf("log contained control characters: %q", out)
	}
}

func TestLevelFiltering(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, LevelInfo, nil)
	l.Debug("sched", "debug line", nil)
	if buf.Len() != 0 {
		t.Fatalf("debug logged below the info threshold: %s", buf.String())
	}
	l.Info("sched", "info line", nil)
	if !strings.Contains(buf.String(), "info line") {
		t.Fatalf("info line not logged: %s", buf.String())
	}
}

func TestEventSinkOnlyForWarnAndAbove(t *testing.T) {
	var buf bytes.Buffer
	sink := &recordingSink{}
	l := New(&buf, LevelDebug, sink)
	l.Info("svc", "started", nil)
	l.Warn("svc", "warn", nil)
	l.Error("svc", "error", nil)
	if len(sink.events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(sink.events))
	}
	if sink.events[0].level != LevelWarn || sink.events[1].level != LevelError {
		t.Fatalf("unexpected levels: %+v", sink.events)
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	w, err := NewRotatingWriter(path, 100, 3)
	if err != nil {
		t.Fatalf("NewRotatingWriter: %v", err)
	}
	defer w.Close()
	line := bytes.Repeat([]byte("x"), 60)
	for i := 0; i < 5; i++ {
		if _, err := w.Write(line); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("current log file missing: %v", err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotated .1 file missing: %v", err)
	}
}

func TestJSONFields(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, LevelDebug, nil)
	l.Log(LevelInfo, "engine", "applied", Fields{"checksum": "abc", "config_name": "demo"})
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	if rec["component"] != "engine" || rec["checksum"] != "abc" || rec["config_name"] != "demo" {
		t.Fatalf("unexpected record: %v", rec)
	}
	if rec["time"] == "" {
		t.Fatalf("missing time field")
	}
}

type recordedEvent struct {
	eventID uint32
	level   Level
	message string
}

type recordingSink struct{ events []recordedEvent }

func (s *recordingSink) Log(eventID uint32, level Level, message string) {
	s.events = append(s.events, recordedEvent{eventID, level, message})
}

// TestUnreachableEventRateLimited: the "server unreachable" (1600) event is sent
// on the first occurrence and on state changes only, not on every retry (brief
// §7.5, R10).
func TestUnreachableEventRateLimited(t *testing.T) {
	var buf bytes.Buffer
	sink := &recordingSink{}
	l := New(&buf, LevelDebug, sink)
	for i := 0; i < 3; i++ {
		l.Warn("svc", "server unreachable", nil)
	}
	if len(sink.events) != 1 {
		t.Fatalf("3 consecutive unreachable logs must emit 1 event, got %d", len(sink.events))
	}
	if sink.events[0].eventID != 1600 {
		t.Fatalf("unreachable event id = %d, want 1600", sink.events[0].eventID)
	}
	// A different warning implies a state change, so the next unreachable emits
	// again (and the "apply failed" event itself fires).
	l.Warn("svc", "apply failed", nil)
	l.Warn("svc", "server unreachable", nil)
	if len(sink.events) != 3 {
		t.Fatalf("expected 3 events after a state change, got %d", len(sink.events))
	}
	if sink.events[1].eventID != 1201 {
		t.Fatalf("apply failed event id = %d, want 1201", sink.events[1].eventID)
	}
	if sink.events[2].eventID != 1600 {
		t.Fatalf("second unreachable event id = %d, want 1600", sink.events[2].eventID)
	}
}

// TestSensitiveKeysRedacted: the registration key, proxy credentials, private
// key material and certificate private data never reach a log line (brief §7.5,
// R10). Substring keys are caught, not just exact names.
func TestSensitiveKeysRedacted(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, LevelDebug, nil)
	l.Info("enrol", "register", Fields{
		"registration_key":         "RKEY123",
		"proxy_password":           "PROXYPASS",
		"private_key":              "PRIVKEY",
		"certificate_private_data": "CERTPRIV",
		"authorization":            "Shared SIG",
		"url":                      "https://pull.example.com",
	})
	out := buf.String()
	for _, secret := range []string{"RKEY123", "PROXYPASS", "PRIVKEY", "CERTPRIV", "Shared SIG"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log leaked a secret (%q): %s", secret, out)
		}
	}
	if !strings.Contains(out, "pull.example.com") {
		t.Fatalf("a non-secret field must be preserved: %s", out)
	}
}

// TestEscapeCapsControlAndLength: Escape strips control bytes and caps at 512
// bytes without splitting a UTF-8 rune (brief §7.5, R10).
func TestEscapeCapsControlAndLength(t *testing.T) {
	got := Escape("a\x01b\x02c")
	if strings.ContainsAny(got, "\x01\x02") {
		t.Fatalf("Escape left control bytes in %q", got)
	}
	long := strings.Repeat("é", 600) // 1200 UTF-8 bytes
	got = Escape(long)
	if len(got) > 512 {
		t.Fatalf("Escape did not cap length: %d", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatalf("Escape returned invalid UTF-8")
	}
}
