package cli

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/logx"
)

// TestBuildMofSignerReturnsError: a certificate store that fails is an error, logged
// with 1501, and never a silent nil.
func TestBuildMofSignerReturnsError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "certs")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	broken := certstore.NewStore(file, "node", 2048, time.Hour, 0) // a file, not a directory
	if s, err := buildMofSigner(broken); err == nil || s != nil {
		t.Fatalf("buildMofSigner = %v, %v, want nil and an error", s, err)
	}
	if s, err := buildMofSigner(nil); err == nil || s != nil {
		t.Fatalf("without a store: %v, %v, want nil and an error", s, err)
	}
	sink := &recordingSink{}
	if s := newMofSigner(broken, logx.New(nil, logx.LevelInfo, sink)); s != nil {
		t.Fatalf("newMofSigner = %v, want nil", s)
	}
	if len(sink.ids) != 1 || sink.ids[0] != 1501 {
		t.Fatalf("events = %v, want one 1501", sink.ids)
	}
	good := certstore.NewStore(filepath.Join(t.TempDir(), "certs"), "node", 2048, time.Hour, 0)
	if s, err := buildMofSigner(good); err != nil || s == nil {
		t.Fatalf("a good store: %v, %v", s, err)
	}
}
