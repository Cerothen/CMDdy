package handlers

import (
	"net/http"
	"strings"
	"testing"
)

// /api/status carries no tunnel summary while the tunnel is off, so the sidebar hides it.
func TestStatusTunnelOffIsNull(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "GET", "/api/status", "")
	if code != http.StatusOK || !strings.Contains(string(b), `"tunnel":null`) {
		t.Fatalf("status: %d %s", code, b)
	}
}

// The tunnel's log is served from its file under the data folder.
func TestTunnelLogsEndpoint(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "GET", "/api/settings/tunnel/logs?last=5", "")
	if code != http.StatusOK || !strings.Contains(string(b), `"lines":`) {
		t.Fatalf("logs: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "GET", "/api/settings/tunnel/logs?since=nope", ""); code != http.StatusBadRequest {
		t.Fatalf("bad since: %d", code)
	}
}
