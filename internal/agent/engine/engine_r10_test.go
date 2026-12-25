package engine

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
)

// TestNoMofContentInLogs: MOF content is never written to any log line (brief
// §7.5 "Never logged", R10). The logs may carry the checksum but never the bytes.
func TestNoMofContentInLogs(t *testing.T) {
	const marker = "XKCD-42 secret mof payload"
	pull := &fakePuller{action: testActionApply(), mof: []byte(marker)}
	e, _, _ := newTestEngine(t, pull)
	var buf bytes.Buffer
	e.Log = logx.New(&buf, logx.LevelDebug, nil)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(buf.String(), marker) {
		t.Fatalf("MOF content leaked into a log line:\n%s", buf.String())
	}
	// Logging happened, so the absence of the marker is meaningful.
	if buf.Len() == 0 {
		t.Fatalf("expected log lines to be written")
	}
}

// TestNoMOFContentOnFailedApply: even a failed apply (whose error may describe
// the config name and status) never reproduces the MOF bytes (brief §7.5, R10).
func TestNoMOFContentOnFailedApply(t *testing.T) {
	const marker = "XKCD-99 secret mof payload"
	pull := &fakePuller{action: testActionApply(), mof: []byte(marker)}
	e, script, _ := newTestEngine(t, pull)
	script.applyResult = ApplyResult{Status: "Failed"}
	var buf bytes.Buffer
	e.Log = logx.New(&buf, logx.LevelDebug, nil)
	if err := e.Run(context.Background()); err == nil {
		t.Fatalf("Run must fail on a non-success apply")
	}
	if strings.Contains(buf.String(), marker) {
		t.Fatalf("MOF content leaked into a log line on failure:\n%s", buf.String())
	}
}
