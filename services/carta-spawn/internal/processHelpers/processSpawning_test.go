package processHelpers

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/websocket"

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

func TestLineWriterBoundsUnfinishedLines(t *testing.T) {
	var out bytes.Buffer
	var lines []string
	w := &lineWriter{out: &out, onLine: func(l string) { lines = append(lines, l) }}

	chunk := bytes.Repeat([]byte("x"), 1000)
	for range 2 * maxLineBytes / len(chunk) {
		if n, err := w.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if len(w.partial) > maxLineBytes {
		t.Fatalf("retained %d bytes of an unfinished line, limit %d", len(w.partial), maxLineBytes)
	}
	written := out.Len()

	const ready = "Listening on port 3002 with top level folder /"
	tail := "\n" + ready[:20]
	for _, s := range []string{tail, ready[20:] + "\r\n"} {
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if len(lines) != 2 || lines[1] != ready {
		t.Fatalf("the readiness line after an over-long line was not reported, got %d lines", len(lines))
	}
	if want := 2 * maxLineBytes / len(chunk) * len(chunk); written != want {
		t.Fatalf("forwarded %d bytes, want %d", written, want)
	}
}

// The controller waits for the spawner to answer, so a backend that accepts the
// connection and then hangs must not hold the startup request open.
func TestWorkerCheckGivesUpOnSilentBackend(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		<-release
		_ = conn.Close()
	}))
	defer server.Close()
	defer close(release)

	done := make(chan error, 1)
	port := server.Listener.Addr().(*net.TCPAddr).Port
	go func() { done <- TestWorker(context.Background(), port, 200*time.Millisecond) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a backend that never answers must fail the check")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("check waited on a backend that never answers")
	}
}
