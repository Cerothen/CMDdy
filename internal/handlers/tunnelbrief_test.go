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

// Both log-file settings are off by default and saved when turned on.
func TestLogFileSettingsDefaultOff(t *testing.T) {
	mux, c := round20Server(t)
	_, b := call20(t, mux, c, "GET", "/api/settings", "")
	if !strings.Contains(string(b), `"caddy_log_file":false`) {
		t.Fatalf("settings: %s", b)
	}
	if code, b := call20(t, mux, c, "PUT", "/api/settings", `{"caddy_log_file":true}`); code != http.StatusOK || !strings.Contains(string(b), `"caddy_log_file":true`) {
		t.Fatalf("save: %d %s", code, b)
	}
	_, b = call20(t, mux, c, "GET", "/api/settings/tunnel", "")
	if !strings.Contains(string(b), `"log_to_file":false`) {
		t.Fatalf("tunnel: %s", b)
	}
}
