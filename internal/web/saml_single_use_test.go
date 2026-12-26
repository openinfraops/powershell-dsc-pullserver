package web

import (
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/golang-jwt/jwt/v5"
)

func TestSamlUsesTake(t *testing.T) {
	now := time.Now()
	session := func(subject string, at time.Time) samlsp.JWTSessionClaims {
		return samlsp.JWTSessionClaims{RegisteredClaims: jwt.RegisteredClaims{Subject: subject, IssuedAt: jwt.NewNumericDate(at)}}
	}
	u := &samlUses{used: make(map[[sha256.Size]byte]time.Time)}

	// Simultaneous uses of one session: only one is accepted.
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if u.take(session("bob", now), now) {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d times, want 1", accepted.Load())
	}
	if !u.take(session("alice", now), now) {
		t.Fatal("another user's session must be accepted")
	}
	if u.take(samlsp.JWTSessionClaims{}, now) {
		t.Fatal("a session without date must be refused")
	}
	// A session leaves the memory only once its age alone refuses it.
	later := now.Add(samlLoginWindow + time.Second)
	if !u.take(session("carol", later), later) || len(u.used) != 1 {
		t.Fatalf("%d sessions remembered, want 1", len(u.used))
	}
	if u.take(session("bob", now), later) {
		t.Fatal("a forgotten session was accepted again")
	}
}
