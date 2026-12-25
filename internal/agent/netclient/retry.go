package netclient

import (
	"math/rand"
	"time"
)

// backoff produces per-attempt delays with bounded exponential growth and
// jitter. It is not safe for concurrent use; each Client owns one.
type backoff struct {
	base   time.Duration
	max    time.Duration
	jitter float64
	rng    *rand.Rand
}

func newBackoff(o RetryOptions) backoff {
	return backoff{
		base:   o.BaseBackoff,
		max:    o.MaxBackoff,
		jitter: o.Jitter,
		// #nosec G404 -- spreads the delays between agents, it protects nothing
		rng: rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// delay returns the delay before retrying after the given (0-based) attempt.
func (b *backoff) delay(attempt int) time.Duration {
	shift := attempt
	if shift > 10 {
		shift = 10 // avoid overflow; the max cap dominates anyway
	}
	d := b.base * time.Duration(1<<uint(shift))
	if d > b.max {
		d = b.max
	}
	if b.jitter > 0 {
		delta := (b.rng.Float64()*2 - 1) * b.jitter
		d = time.Duration(float64(d) * (1 + delta))
	}
	// Hard clamp after jitter so the cap is a real ceiling.
	if d > b.max {
		d = b.max
	}
	if d < 0 {
		d = 0
	}
	return d
}
