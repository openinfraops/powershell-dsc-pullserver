package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestShutdownServers_ListenerError covers acceptance #1 of issue #72: when a
// listener fails (port already in use), shutdownServers returns a non-nil error
// instead of calling os.Exit, allowing the calling layer to propagate a non-zero
// exit code after a clean shutdown.
func TestShutdownServers_ListenerError(t *testing.T) {
	// We reserve a local port to force a "port already in use" failure on the
	// second bind (the listener is held by ln for the whole test duration).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind a test port: %v", err)
	}
	defer ln.Close()

	srvErr := make(chan error, 2)
	srv := &http.Server{Addr: ln.Addr().String(), Handler: http.NewServeMux()}
	// Same pattern as the production goroutines: the listener error is reported
	// on srvErr (except ErrServerClosed), never via os.Exit.
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			srvErr <- err
		}
	}()

	ctx := context.Background() // never cancelled: we test the srvErr branch
	runErr := shutdownServers(ctx, srvErr, srv)
	if runErr == nil {
		t.Fatalf("expected a non-nil error when the port is already in use")
	}
	if !strings.Contains(strings.ToLower(runErr.Error()), "bind") {
		t.Fatalf("expected a bind / address-in-use error, got: %v", runErr)
	}
	t.Logf("listener error propagated: %v", runErr)
}

// TestShutdownServers_GracefulCancel verifies that context cancellation
// (service Stop/Shutdown or OS signal) triggers a graceful shutdown and returns
// nil, which corresponds to an exit with code 0.
func TestShutdownServers_GracefulCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind a test port: %v", err)
	}
	addr := ln.Addr().String()

	srv := &http.Server{Handler: http.NewServeMux()}
	go func() {
		_ = srv.Serve(ln)
	}()

	// Wait until the server actually accepts connections: http.Server only
	// registers the listener (trackListener) once Serve starts, so Shutdown may
	// otherwise run before the listener is tracked and fail to close it. A
	// successful dial proves Serve is past that point, making the shutdown
	// deterministic.
	deadline := time.Now().Add(5 * time.Second)
	for {
		probe, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			probe.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start accepting connections in time: %v", addr)
		}
		time.Sleep(5 * time.Millisecond)
	}

	srvErr := make(chan error, 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled: graceful shutdown path

	runErr := shutdownServers(ctx, srvErr, srv)
	if runErr != nil {
		t.Fatalf("expected nil error on graceful context cancellation, got: %v", runErr)
	}

	// After the shutdown, the listener must be closed: a new connection must be
	// refused, proving the server was stopped cleanly.
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatalf("expected connection to be refused after graceful shutdown, but dial to %s succeeded", addr)
	}
}

// TestMainHasNoOsExitInGoroutines covers acceptance #2 of issue #72: no
// goroutine (`go func() {}` block) must call os.Exit. Listener errors must be
// propagated via srvErr to allow a clean shutdown.
func TestMainHasNoOsExitInGoroutines(t *testing.T) {
	content, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("failed to read main.go: %v", err)
	}
	lines := strings.Split(string(content), "\n")
	foundGoroutine := false

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(trimmed, "go func()") {
			continue
		}
		foundGoroutine = true
		// Follows the brace depth to stay within the `go func() {}` block,
		// including when it contains nested braces.
		depth := strings.Count(lines[i], "{") - strings.Count(lines[i], "}")
		for j := i; j < len(lines); j++ {
			if strings.Contains(lines[j], "os.Exit") {
				t.Fatalf("issue #72: os.Exit call found inside a goroutine at main.go:%d: %s",
					j+1, strings.TrimSpace(lines[j]))
			}
			if j > i {
				depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
			}
			if depth <= 0 {
				break
			}
		}
	}
	if !foundGoroutine {
		t.Fatal("no `go func()` goroutines found in main.go; scan may be stale")
	}
}
