package auth

import (
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// C18: a renewal never outlives the absolute maximum.
func TestSessionExpiryIsCappedByMaximum(t *testing.T) {
	cfg := &config.AppConfig{}
	start := time.Unix(1_800_000_000, 0)
	if got := SessionExpiry(start, start, cfg); got != start.Add(time.Hour) {
		t.Fatalf("idle window: %v", got.Sub(start))
	}
	if got := SessionExpiry(start.Add(11*time.Hour+30*time.Minute), start, cfg); got != start.Add(12*time.Hour) {
		t.Fatalf("maximum: %v", got.Sub(start))
	}
}
