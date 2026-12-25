package logx

import (
	"os"
	"path/filepath"
	"testing"
)

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	var b []byte
	for _, l := range lines {
		b = append(b, l...)
		b = append(b, '\n')
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestTailReturnsLastNLinesOldestFirst(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.log")
	lines := []string{
		`{"time":"a","level":"info","message":"one"}`,
		`{"time":"b","level":"info","message":"two"}`,
		`{"time":"c","level":"warn","message":"three"}`,
		`{"time":"d","level":"error","message":"four"}`,
	}
	writeLines(t, p, lines...)

	got, err := Tail(p, 2)
	if err != nil {
		t.Fatalf("Tail: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 lines, got %d: %v", len(got), got)
	}
	for i, want := range []string{lines[2], lines[3]} {
		if got[i] != want {
			t.Fatalf("line %d = %q, want %q", i, got[i], want)
		}
	}
}

func TestTailSkipsNonJSONLines(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.log")
	// A partial write from a rotation boundary must not be rendered.
	writeLines(t, p,
		`{"time":"a","level":"info","message":"good"}`,
		`{"time":"b","level":"info","message":`,
		`{"time":"c","level":"info","message":"also good"}`,
	)
	got, err := Tail(p, 10)
	if err != nil {
		t.Fatalf("Tail: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 valid lines, got %d: %v", len(got), got)
	}
}

func TestTailReadsAcrossRotatedFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.log")
	// path.1 is the older rotated file, path is the current one.
	writeLines(t, filepath.Join(dir, "agent.log.1"),
		`{"time":"a","level":"info","message":"old1"}`,
		`{"time":"b","level":"info","message":"old2"}`,
	)
	writeLines(t, p,
		`{"time":"c","level":"info","message":"new1"}`,
		`{"time":"d","level":"info","message":"new2"}`,
	)
	got, err := Tail(p, 3)
	if err != nil {
		t.Fatalf("Tail: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 lines, got %d: %v", len(got), got)
	}
	if got[0] != `{"time":"b","level":"info","message":"old2"}` {
		t.Fatalf("first (oldest) line = %q", got[0])
	}
	if got[2] != `{"time":"d","level":"info","message":"new2"}` {
		t.Fatalf("last (newest) line = %q", got[2])
	}
}

func TestTailNoFileReturnsEmptyNoError(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "does-not-exist.log")
	got, err := Tail(p, 5)
	if err != nil {
		t.Fatalf("Tail: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("want 0 lines, got %d", len(got))
	}
}
