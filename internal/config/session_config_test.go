package config

import "testing"

func TestValidateSession(t *testing.T) {
	for _, c := range []struct {
		idle, max int
		ok        bool
	}{{0, 0, true}, {60, 12, true}, {5, 1, true}, {4, 12, false}, {1441, 168, false}, {60, 169, false}, {-1, 12, false}, {120, 1, false}} {
		if err := (HTTPConfig{SessionIdleMinutes: c.idle, SessionMaxHours: c.max}).validateSession(); (err == nil) != c.ok {
			t.Errorf("idle=%d max=%d: err=%v, want ok=%v", c.idle, c.max, err, c.ok)
		}
	}
}
