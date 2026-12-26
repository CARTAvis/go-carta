package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/CARTAvis/go-carta/pkg/config"
	"github.com/CARTAvis/go-carta/services/carta-spawn/internal/processHelpers"
)

func TestRegistry_CapsWorkersPerUser(t *testing.T) {
	r := newWorkerRegistry()
	for i := 0; i < maxWorkersPerUser; i++ {
		if !r.reserve("alice") {
			t.Fatalf("slot %d refused below the limit", i)
		}
	}
	if r.reserve("alice") {
		t.Fatal("a worker past the per-user limit must be refused")
	}
	if !r.reserve("bob") {
		t.Fatal("one user's workers must not count against another")
	}
	r.release("alice")
	if !r.reserve("alice") {
		t.Fatal("a released slot must be reusable")
	}
}

// Backends time out by themselves, and a restarted controller no longer knows
// their ids to DELETE them, so the slot must come back without that.
func TestRegistry_ReturnsSlotOnceWhenWorkerExits(t *testing.T) {
	script := filepath.Join(t.TempDir(), "backend.sh")
	body := "#!/bin/sh\necho 'Listening on port 1 with top level folder /'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	r := newWorkerRegistry()
	count := func() int {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.perUser["alice"]
	}
	r.reserve("alice") // another backend, which stays running
	r.reserve("alice")

	cfg := config.SpawnerConfig{WorkerExec: script, RunAsCurrentUser: true, Timeout: 5 * time.Second}
	w, err := processHelpers.SpawnWorker(context.Background(), cfg, "alice")
	if w == nil {
		t.Fatal(err)
	}
	r.releaseOnExit(w)

	for deadline := time.Now().Add(5 * time.Second); count() == 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("slot still taken after the worker exited")
		}
	}
	if err := w.Stop(time.Second); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != 1 {
		t.Fatalf("user holds %d slots, want 1", got)
	}
}
