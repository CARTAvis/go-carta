package session

import (
	"testing"
	"time"

	"github.com/CARTAvis/go-carta/pkg/cartaDefinitions"
)

func TestSetFileWorker_CapsDedicatedBackends(t *testing.T) {
	s := newTestSession()
	for id := int32(0); id < maxFileBackends; id++ {
		if _, err := s.setFileWorker(id, newTestWorker(s, id)); err != nil {
			t.Fatalf("file %d: %v", id, err)
		}
	}
	if _, err := s.setFileWorker(maxFileBackends, newTestWorker(s, maxFileBackends)); err == nil {
		t.Fatal("opening one file past the limit must be refused")
	}
	if _, err := s.setFileWorker(0, newTestWorker(s, 0)); err != nil {
		t.Fatalf("replacing an open file must not count against the limit: %v", err)
	}
}

// A backend that stops reading must not hold up the session's read loop, and
// the client must hear that its request was dropped.
func TestSendToWorker_FullQueueFailsFastAndTellsClient(t *testing.T) {
	s := newTestSession()
	w := newTestWorker(s, 0)
	for i := 0; i < cap(w.sendChan); i++ {
		w.sendChan <- outbound{}
	}

	start := time.Now()
	err := s.sendToWorker(w, cartaDefinitions.EventType_SET_IMAGE_CHANNELS, 1, nil)
	if err == nil {
		t.Fatal("send to a full queue should fail")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("send to a full queue blocked for %v", elapsed)
	}
	if len(s.clientSendChan) != 1 {
		t.Fatalf("client should get one error message, got %d", len(s.clientSendChan))
	}
}
