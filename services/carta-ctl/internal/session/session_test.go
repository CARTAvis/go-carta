package session

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/CARTAvis/go-carta/pkg/cartaDefinitions"
	"github.com/CARTAvis/go-carta/services/carta-ctl/internal/cartaHelpers"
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
	if got := clientEvent(t, s); got != cartaDefinitions.EventType_ERROR_DATA {
		t.Fatalf("client got %v, want an error message", got)
	}
}

// The client waits for the reply to each of these, so a dropped one must fail
// under its own request id rather than leave the client waiting.
func TestSendToWorker_FullQueueFailsRequestsAwaitingReply(t *testing.T) {
	s := newTestSession()
	w := newTestWorker(s, 0)
	for i := 0; i < cap(w.sendChan); i++ {
		w.sendChan <- outbound{}
	}
	for request, reply := range replies {
		if err := s.sendToWorker(w, request, 7, nil); err == nil {
			t.Fatalf("%v: send to a full queue should fail", request)
		}
		out := <-s.clientSendChan
		prefix, err := cartaHelpers.DecodeMessagePrefix(out.data)
		if err != nil {
			t.Fatal(err)
		}
		if prefix.EventType != reply.eventType || prefix.RequestId != 7 {
			t.Fatalf("%v: got %v for request %d, want %v for request 7", request, prefix.EventType, prefix.RequestId, reply.eventType)
		}
	}
}

func TestSendToWorker_DroppedOpenFileNamesTheFile(t *testing.T) {
	s := newTestSession()
	w := newTestWorker(s, 0)
	for i := 0; i < cap(w.sendChan); i++ {
		w.sendChan <- outbound{}
	}
	if err := s.sendToWorker(w, cartaDefinitions.EventType_OPEN_FILE, 7, marshal(t, &cartaDefinitions.OpenFile{FileId: 3})); err == nil {
		t.Fatal("send to a full queue should fail")
	}
	var ack cartaDefinitions.OpenFileAck
	if err := proto.Unmarshal((<-s.clientSendChan).data[8:], &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Success || ack.FileId != 3 || ack.Message == "" {
		t.Fatalf("got %v, want a failure for file 3 with a message", &ack)
	}
}
