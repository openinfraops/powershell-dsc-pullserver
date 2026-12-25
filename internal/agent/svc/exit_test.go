package svc

import (
	"context"
	"errors"
	"testing"
)

func TestServiceErrorIsNotCleanStop(t *testing.T) {
	for _, c := range []struct {
		name     string
		err      error
		stop     bool
		specific bool
		code     uint32
	}{
		{"loop failed", errors.New("cannot build the engine"), false, true, 1},
		{"loop ended without a stop request", nil, false, true, 1},
		{"stop requested", nil, true, false, 0},
		{"stop requested, loop canceled", context.Canceled, true, false, 0},
		{"stop requested, loop failed while stopping", errors.New("x"), true, false, 0},
	} {
		if specific, code := exitStatus(c.err, c.stop); specific != c.specific || code != c.code {
			t.Errorf("%s: %v, %d; want %v, %d", c.name, specific, code, c.specific, c.code)
		}
	}
}
