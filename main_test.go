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

// TestShutdownServers_ListenerError couvre l'acceptation #1 de l'issue #72 :
// lorsqu'un listener échoue (port déjà utilisé), shutdownServers retourne une
// erreur non nulle au lieu d'appeler os.Exit, ce qui permet à la couche
// appelante de propager un code de sortie non nul après un arrêt propre.
func TestShutdownServers_ListenerError(t *testing.T) {
	// On réserve un port local pour forcer un échec "port déjà utilisé" sur le
	// second bind (le listener est détenu par ln pendant toute la durée du test).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind a test port: %v", err)
	}
	defer ln.Close()

	srvErr := make(chan error, 2)
	srv := &http.Server{Addr: ln.Addr().String(), Handler: http.NewServeMux()}
	// Même motif que les goroutines de production : l'erreur de listener est
	// signalée sur srvErr (sauf ErrServerClosed), jamais via os.Exit.
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			srvErr <- err
		}
	}()

	ctx := context.Background() // jamais annulé : on teste la branche srvErr
	runErr := shutdownServers(ctx, srvErr, srv)
	if runErr == nil {
		t.Fatalf("expected a non-nil error when the port is already in use")
	}
	if !strings.Contains(strings.ToLower(runErr.Error()), "bind") {
		t.Fatalf("expected a bind / address-in-use error, got: %v", runErr)
	}
	t.Logf("listener error propagated: %v", runErr)
}

// TestShutdownServers_GracefulCancel vérifie que l'annulation du contexte
// (Stop/Shutdown du service ou signal OS) déclenche un shutdown gracieux et
// retourne nil, ce qui correspond à une sortie avec code 0.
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

	srvErr := make(chan error, 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // déjà annulé : chemin d'arrêt gracieux

	runErr := shutdownServers(ctx, srvErr, srv)
	if runErr != nil {
		t.Fatalf("expected nil error on graceful context cancellation, got: %v", runErr)
	}

	// Après le shutdown, le listener doit être fermé : une nouvelle connexion
	// doit être refusée, preuve que le serveur a été arrêté proprement.
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatalf("expected connection to be refused after graceful shutdown, but dial to %s succeeded", addr)
	}
}

// TestMainHasNoOsExitInGoroutines couvre l'acceptation #2 de l'issue #72 :
// aucune goroutine (bloc `go func() {}`) ne doit appeler os.Exit. Les erreurs
// de listener doivent être propagées via srvErr pour permettre un arrêt propre.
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
		// Suit la profondeur d'accolades pour rester dans le bloc `go func() {}`,
		// y compris lorsqu'il contient des accolades imbriquées.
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
