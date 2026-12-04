package processHelpers

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/CARTAvis/go-carta/pkg/config"
)

// startTestWorker runs script the way SpawnWorker runs a backend, in its own
// process group, and waits until it prints "ready" so signals cannot arrive
// before the script has set its traps.
func startTestWorker(t *testing.T, script string) *Worker {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "ready\n" {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		t.Fatalf("worker did not report ready: %q, %v", line, err)
	}

	w := &Worker{cmd: cmd, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(w.exited)
	}()
	t.Cleanup(func() { _ = w.Kill() })
	return w
}

func TestWorkerStop_ExitsOnSigterm(t *testing.T) {
	w := startTestWorker(t, `echo ready; exec sleep 30`)

	start := time.Now()
	if err := w.Stop(10 * time.Second); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if w.Alive() {
		t.Fatal("worker should have exited")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Stop waited %v, so the worker was not stopped by SIGTERM", elapsed)
	}
	if status := w.cmd.ProcessState.Sys().(syscall.WaitStatus); status.Signal() != syscall.SIGTERM {
		t.Fatalf("worker ended by %v, want SIGTERM", status.Signal())
	}
}

func TestWorkerStop_KillsAfterGrace(t *testing.T) {
	// An ignored signal stays ignored across exec, so sleep ignores it too.
	w := startTestWorker(t, `trap '' TERM; echo ready; exec sleep 30`)

	grace := 200 * time.Millisecond
	start := time.Now()
	if err := w.Stop(grace); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if w.Alive() {
		t.Fatal("worker should have been killed")
	}
	if elapsed := time.Since(start); elapsed < grace {
		t.Fatalf("Stop returned after %v, before the %v grace period", elapsed, grace)
	}
	if status := w.cmd.ProcessState.Sys().(syscall.WaitStatus); status.Signal() != syscall.SIGKILL {
		t.Fatalf("worker ended by %v, want SIGKILL", status.Signal())
	}
}

func TestWorkerStop_AlreadyExited(t *testing.T) {
	w := startTestWorker(t, `echo ready`)
	<-w.exited

	if err := w.Stop(time.Second); err != nil {
		t.Fatalf("Stop on an exited worker: %v", err)
	}
}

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
