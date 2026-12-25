package logs

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// setupSlogCapture builds a slog test handler at the given level, installs it
// as the package logger + default, and returns a buffer capturing every line.
func setupSlogCapture(t *testing.T, level slog.Level, format string) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	prevWriter := testWriter
	SetTestWriter(buf)
	t.Cleanup(func() { SetTestWriter(prevWriter) })

	prevLogger := logger
	SetupSlog(levelString(level), format)
	t.Cleanup(func() { logger = prevLogger; slog.SetDefault(prevLogger) })

	return buf
}

func TestSlogHandlerLevelGating(t *testing.T) {
	buf := setupSlogCapture(t, slog.LevelInfo, "text")

	slog.Debug("DEBUG line should be filtered at info level")
	slog.Info("INFO line should appear")
	slog.Warn("WARN line should appear")
	slog.Error("ERROR line should appear")

	out := buf.String()
	for _, want := range []string{
		"INFO line should appear",
		"WARN line should appear",
		"ERROR line should appear",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in captured output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "DEBUG line should be filtered") {
		t.Fatalf("debug line leaked at info level:\n%s", out)
	}
	// The level tag must prefix each line (OPT4/F25).
	if !strings.Contains(out, "INFO INFO line") {
		t.Fatalf("expected an 'INFO ' level tag:\n%s", out)
	}
}

func TestSlogHandlerDebugEnabled(t *testing.T) {
	buf := setupSlogCapture(t, slog.LevelDebug, "text")
	slog.Debug("DEBUG now enabled")
	if !strings.Contains(buf.String(), "DEBUG DEBUG now enabled") {
		t.Fatalf("expected debug line at debug level:\n%s", buf.String())
	}
}

func TestSlogHandlerJSONFormat(t *testing.T) {
	buf := setupSlogCapture(t, slog.LevelInfo, "json")
	slog.Error("json error message")
	out := buf.String()
	if !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, `"msg":"json error message"`) {
		t.Fatalf("expected a JSON object with level and msg:\n%s", out)
	}
}

func TestSlogHandlerMarkerCategoryRouting(t *testing.T) {
	buf := setupSlogCapture(t, slog.LevelInfo, "text")
	// A slice of markers that the production calls keep in their message text.
	slog.Info("[GETREPORTS] AgentId=x")
	_ = WriteLogFile("INFO [HTTP] GET /api/v1/agents 200")
	out := buf.String()
	if !strings.Contains(out, "[GETREPORTS]") {
		t.Fatalf("expected marker preserved in output:\n%s", out)
	}
}
