package spawnerHelpers

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Giving up on a startup the spawner still completes would leave a backend
// running that nobody has the id of.
func TestRequestWorkerStartup_OutlastsClientTimeout(t *testing.T) {
	previous := client.Timeout
	client.Timeout = 10 * time.Millisecond
	t.Cleanup(func() { client.Timeout = previous })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`{"workerId": "slow"}`))
	}))
	defer server.Close()

	info, err := RequestWorkerStartup(server.URL, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if info.WorkerId != "slow" {
		t.Fatalf("got worker id %q, want slow", info.WorkerId)
	}
}
