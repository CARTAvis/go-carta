package session

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/CARTAvis/go-carta/pkg/cartaDefinitions"
	"github.com/CARTAvis/go-carta/services/carta-ctl/internal/cartaHelpers"
	"github.com/CARTAvis/go-carta/services/carta-ctl/internal/spawnerHelpers"
)

// outbound is one frame queued for a connection's send handler.
type outbound struct {
	messageType int
	data        []byte
}

// sendHandler is a connection's only writer. It stops at the first write
// error, since the connection is unusable from then on.
func sendHandler(channel <-chan outbound, done <-chan struct{}, conn *websocket.Conn, name string) {
	slog.Debug("Starting send handler", "name", name)
	defer slog.Debug("Send handler exiting", "name", name)
	for {
		select {
		case out := <-channel:
			if err := conn.WriteMessage(out.messageType, out.data); err != nil {
				slog.Error("Error sending message", "name", name, "error", err)
				return
			}
		case <-done:
			return
		}
	}
}

// handleProxiedMessage forwards a message with no dedicated handler to the
// worker serving its file, or to the shared worker.
func (s *Session) handleProxiedMessage(eventType cartaDefinitions.EventType, requestId uint32, bytes []byte) error {
	if s.multiBackend {
		if fileId, ok := cartaHelpers.ExtractFileIdFromBytes(eventType, bytes); ok {
			return s.sendToWorker(s.workerForFile(fileId), eventType, requestId, bytes)
		}
	}
	return s.proxyToShared(eventType, requestId, bytes)
}

func (s *Session) proxyToShared(eventType cartaDefinitions.EventType, requestId uint32, bytes []byte) error {
	return s.sendToWorker(s.getSharedWorker(), eventType, requestId, bytes)
}

func (s *Session) sendToWorker(worker *SessionWorker, eventType cartaDefinitions.EventType, requestId uint32, bytes []byte) error {
	if worker == nil {
		return fmt.Errorf("no worker available to handle %v", eventType)
	}
	slog.Debug("Proxying message from client to worker", "eventType", eventType, "workerName", worker.name)
	err := worker.enqueue(cartaHelpers.PrepareBinaryMessage(relabelForBackend(worker, eventType, bytes), eventType, requestId))
	if errors.Is(err, errBackendBehind) {
		s.reportDropped(eventType, requestId, bytes)
	}
	return err
}

// replies holds the reply the client awaits for each request that has one. All
// of them have success and message fields.
var replies = map[cartaDefinitions.EventType]struct {
	eventType cartaDefinitions.EventType
	message   proto.Message
}{
	cartaDefinitions.EventType_FILE_LIST_REQUEST:         {cartaDefinitions.EventType_FILE_LIST_RESPONSE, &cartaDefinitions.FileListResponse{}},
	cartaDefinitions.EventType_FILE_INFO_REQUEST:         {cartaDefinitions.EventType_FILE_INFO_RESPONSE, &cartaDefinitions.FileInfoResponse{}},
	cartaDefinitions.EventType_OPEN_FILE:                 {cartaDefinitions.EventType_OPEN_FILE_ACK, &cartaDefinitions.OpenFileAck{}},
	cartaDefinitions.EventType_SAVE_FILE:                 {cartaDefinitions.EventType_SAVE_FILE_ACK, &cartaDefinitions.SaveFileAck{}},
	cartaDefinitions.EventType_CONCAT_STOKES_FILES:       {cartaDefinitions.EventType_CONCAT_STOKES_FILES_ACK, &cartaDefinitions.ConcatStokesFilesAck{}},
	cartaDefinitions.EventType_REGION_LIST_REQUEST:       {cartaDefinitions.EventType_REGION_LIST_RESPONSE, &cartaDefinitions.RegionListResponse{}},
	cartaDefinitions.EventType_REGION_FILE_INFO_REQUEST:  {cartaDefinitions.EventType_REGION_FILE_INFO_RESPONSE, &cartaDefinitions.RegionFileInfoResponse{}},
	cartaDefinitions.EventType_SET_REGION:                {cartaDefinitions.EventType_SET_REGION_ACK, &cartaDefinitions.SetRegionAck{}},
	cartaDefinitions.EventType_IMPORT_REGION:             {cartaDefinitions.EventType_IMPORT_REGION_ACK, &cartaDefinitions.ImportRegionAck{}},
	cartaDefinitions.EventType_EXPORT_REGION:             {cartaDefinitions.EventType_EXPORT_REGION_ACK, &cartaDefinitions.ExportRegionAck{}},
	cartaDefinitions.EventType_CATALOG_LIST_REQUEST:      {cartaDefinitions.EventType_CATALOG_LIST_RESPONSE, &cartaDefinitions.CatalogListResponse{}},
	cartaDefinitions.EventType_CATALOG_FILE_INFO_REQUEST: {cartaDefinitions.EventType_CATALOG_FILE_INFO_RESPONSE, &cartaDefinitions.CatalogFileInfoResponse{}},
	cartaDefinitions.EventType_OPEN_CATALOG_FILE:         {cartaDefinitions.EventType_OPEN_CATALOG_FILE_ACK, &cartaDefinitions.OpenCatalogFileAck{}},
	cartaDefinitions.EventType_START_ANIMATION:           {cartaDefinitions.EventType_START_ANIMATION_ACK, &cartaDefinitions.StartAnimationAck{}},
	cartaDefinitions.EventType_RESUME_SESSION:            {cartaDefinitions.EventType_RESUME_SESSION_ACK, &cartaDefinitions.ResumeSessionAck{}},
	cartaDefinitions.EventType_MOMENT_REQUEST:            {cartaDefinitions.EventType_MOMENT_RESPONSE, &cartaDefinitions.MomentResponse{}},
	cartaDefinitions.EventType_PV_REQUEST:                {cartaDefinitions.EventType_PV_RESPONSE, &cartaDefinitions.PvResponse{}},
	cartaDefinitions.EventType_FITTING_REQUEST:           {cartaDefinitions.EventType_FITTING_RESPONSE, &cartaDefinitions.FittingResponse{}},
	cartaDefinitions.EventType_REMOTE_FILE_REQUEST:       {cartaDefinitions.EventType_REMOTE_FILE_RESPONSE, &cartaDefinitions.RemoteFileResponse{}},
}

// reportDropped tells the client that its request never reached a backend,
// with a failed reply if it is waiting for one.
func (s *Session) reportDropped(eventType cartaDefinitions.EventType, requestId uint32, bytes []byte) {
	text := fmt.Sprintf("A %v request was dropped because its backend is not keeping up.", eventType)
	reply, ok := replies[eventType]
	if !ok {
		s.sendErrorToClient(text)
		return
	}
	msg := reply.message.ProtoReflect().New()
	fields := msg.Descriptor().Fields()
	msg.Set(fields.ByName("message"), protoreflect.ValueOfString(text))
	if field := fields.ByName("file_id"); field != nil {
		if fileId, ok := cartaHelpers.ExtractFileIdFromBytes(eventType, bytes); ok {
			msg.Set(field, protoreflect.ValueOfInt32(fileId))
		}
	}
	s.sendAckToClient(msg.Interface(), reply.eventType, requestId)
}

// relabelForBackend rewrites a client message about an image the backend
// opened on its own so it names the id that backend knows.
func relabelForBackend(worker *SessionWorker, eventType cartaDefinitions.EventType, bytes []byte) []byte {
	fileId, ok := cartaHelpers.FileIdFromBytes(eventType, bytes)
	if !ok {
		return bytes
	}
	backendFileId, ok := worker.backendFileId(fileId)
	if !ok {
		return bytes
	}
	payload, err := cartaHelpers.RewriteFileId(eventType, bytes, backendFileId)
	if err != nil {
		slog.Error("Failed to relabel a client message", "eventType", eventType, "workerName", worker.name, "error", err)
		return bytes
	}
	return payload
}

func (s *Session) handleStatusMessage(_ cartaDefinitions.EventType, _ uint32, _ []byte) error {
	shared := s.getSharedWorker()
	if shared == nil {
		return fmt.Errorf("status request received before worker registration")
	}
	shared.mu.Lock()
	workerId := shared.workerId
	shared.mu.Unlock()
	if workerId == "" {
		return fmt.Errorf("status request received while the backend is still starting")
	}
	go func() {
		status, err := spawnerHelpers.GetWorkerStatus(workerId, s.SpawnerAddress)
		if err != nil {
			slog.Error("Error getting worker status", "error", err)
			return
		}
		slog.Info("Worker status", "alive", status.Alive, "reachable", status.IsReachable)
	}()
	return nil
}
