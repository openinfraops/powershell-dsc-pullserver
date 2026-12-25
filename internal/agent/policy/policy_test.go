package policy

import (
	"context"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/config"
)

func TestLocalFileMissingReturnsDefaults(t *testing.T) {
	l := &LocalFile{Path: "does-not-exist.json"}
	got, err := l.Resolve(context.Background())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	want := config.Default().Policy
	if got.ConfigurationMode != want.ConfigurationMode {
		t.Fatalf("ConfigurationMode = %q, want %q", got.ConfigurationMode, want.ConfigurationMode)
	}
}

func TestLocalFileReadsPolicy(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/config.json"
	cfg := config.Default()
	cfg.ServerURL = "https://pull.example.com"
	cfg.Policy.RefreshIntervalMinutes = 45
	if err := config.Save(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	l := &LocalFile{Path: path}
	got, err := l.Resolve(context.Background())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.RefreshIntervalMinutes != 45 {
		t.Fatalf("RefreshIntervalMinutes = %d, want 45", got.RefreshIntervalMinutes)
	}
}

func TestServerReturnsNotImplemented(t *testing.T) {
	s := &Server{}
	if _, err := s.Resolve(context.Background()); err != ErrNotImplemented {
		t.Fatalf("Server.Resolve = %v, want ErrNotImplemented", err)
	}
}
