package logs

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"time"
)

// slogHandler is a log/slog handler (OPT4/F25) that renders each record and
// routes it through the existing file + syslog writers. It honours the
// configured minimum level (config.DSCPullServer.LogLevel) and the output
// format (LogFormat: "text" or "json"). The rendered line retains the original
// message text (which carries the per-domain "[MARKER]" prefix), so the marker
// based category routing (classifyMessage) keeps working unchanged.
type slogHandler struct {
	attrs  []slog.Attr
	groups []string
	level  slog.Level
	format string
}

// NewSlogHandler returns a slog.Handler writing through WriteLogFile (file) and
// the syslog sink, gated by level and formatted per format ("text"|"json").
func NewSlogHandler(level slog.Level, format string) slog.Handler {
	return &slogHandler{level: level, format: normalizeLogFormat(format)}
}

// SetupSlog configures the package logger from the configuration (OPT4/F25):
// it builds the handler, stores it as the package logger and calls
// slog.SetDefault so global slog.Debug/Info/Warn/Error also route here.
func SetupSlog(level, format string) {
	lvl := parseSlogLevel(level)
	logger = slog.New(NewSlogHandler(lvl, format))
	slog.SetDefault(logger)
}

// parseSlogLevel converts a configuration string ("debug", "info", "warn",
// "error", case-insensitive) to a slog.Level. Unknown or empty values default
// to Info so an invalid setting does not silence the server.
func parseSlogLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// normalizeLogFormat returns "json" when the config requests it and "text"
// otherwise. An unknown or empty value falls back to the human-readable text
// format so operators never get an empty/blank output by mistake.
func normalizeLogFormat(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "json") {
		return "json"
	}
	return "text"
}

// levelString maps a slog.Level to the uppercase tag used in the text format
// and the JSON "level" field.
func levelString(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "ERROR"
	case l >= slog.LevelWarn:
		return "WARN"
	case l >= slog.LevelInfo:
		return "INFO"
	default:
		return "DEBUG"
	}
}

func (h *slogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h *slogHandler) Handle(ctx context.Context, r slog.Record) error {
	line := h.render(r)
	// The category is derived from the raw message (which carries the
	// "[MARKER]" prefix), independent of the text/json rendering.
	cat := classifyMessage(r.Message)
	return writeSlogLine(line, cat, r.Level)
}

func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h2 := *h
	h2.attrs = append(append([]slog.Attr{}, h.attrs...), attrs...)
	return &h2
}

func (h *slogHandler) WithGroup(name string) slog.Handler {
	h2 := *h
	h2.groups = append(append([]string{}, h.groups...), name)
	return &h2
}

// render produces the line written to the file and syslog: a text line
// "LEVEL message" or a single JSON object.
func (h *slogHandler) render(r slog.Record) string {
	if h.format == "json" {
		return h.renderJSON(r)
	}
	return h.renderText(r)
}

func (h *slogHandler) renderText(r slog.Record) string {
	var b strings.Builder
	b.WriteString(levelString(r.Level))
	b.WriteByte(' ')
	b.WriteString(r.Message)
	appendTextAttrs(&b, r, h.attrs)
	return b.String()
}

func (h *slogHandler) renderJSON(r slog.Record) string {
	m := map[string]any{
		"time":  time.Now().UTC().Format(time.RFC3339Nano),
		"level": levelString(r.Level),
		"msg":   r.Message,
	}
	attrs := map[string]any{}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	for _, a := range h.attrs {
		attrs[a.Key] = a.Value.Any()
	}
	if len(attrs) > 0 {
		m["attrs"] = attrs
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// appendTextAttrs appends record and handler attributes as " key=value" tokens
// to the text line.
func appendTextAttrs(b *strings.Builder, r slog.Record, base []slog.Attr) {
	add := func(a slog.Attr) {
		if a.Key == "" {
			return
		}
		b.WriteByte(' ')
		b.WriteString(a.Key)
		b.WriteByte('=')
		b.WriteString(a.Value.String())
	}
	for _, a := range base {
		add(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		add(a)
		return true
	})
}
