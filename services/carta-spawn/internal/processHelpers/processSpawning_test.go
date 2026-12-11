package processHelpers

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/CARTAvis/go-carta/pkg/config"
)

// Under sudo, killing the worker's group ends the sudo wrapper but not the
// backend, which runs as another user and keeps the output pipes open.
// Stopping the worker must not wait for that backend to exit.
func TestKillDoesNotWaitForOrphanHoldingOutput(t *testing.T) {
	script := filepath.Join(t.TempDir(), "backend.sh")
	// The orphan leaves the process group, as a backend under another uid
	// escapes the group kill, before reporting ready, then holds stdout for
	// longer than the test waits.
	body := "#!/bin/sh\n" +
		"perl -e 'use POSIX; setsid(); $| = 1; print \"Listening on port 1 with top level folder /\\n\"; sleep 15' &\n" +
		"sleep 60\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := config.SpawnerConfig{WorkerExec: script, RunAsCurrentUser: true, Timeout: 5 * time.Second}
	w, err := SpawnWorker(context.Background(), cfg, "tester")
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- w.Kill() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Kill waited on an orphan holding the worker's output")
	}
}
