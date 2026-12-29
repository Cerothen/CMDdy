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

// Every log file is off by default; a format is saved and anything else refused.
func TestLogFileSettings(t *testing.T) {
	mux, c := round20Server(t)
	_, b := call20(t, mux, c, "GET", "/api/settings", "")
	if !strings.Contains(string(b), `"caddy_app_log":"off","caddy_access_log":"off","cmddy_log":"off"`) {
		t.Fatalf("settings: %s", b)
	}
	if code, b := call20(t, mux, c, "PUT", "/api/settings", `{"caddy_access_log":"json"}`); code != http.StatusOK || !strings.Contains(string(b), `"caddy_app_log":"off","caddy_access_log":"json"`) {
		t.Fatalf("save: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "PUT", "/api/settings", `{"cmddy_log":"xml"}`); code != http.StatusBadRequest {
		t.Fatalf("unknown format: %d", code)
	}
	_, b = call20(t, mux, c, "GET", "/api/settings/tunnel", "")
	if !strings.Contains(string(b), `"log_format":"off"`) || strings.Contains(string(b), "log_to_file") {
		t.Fatalf("tunnel: %s", b)
	}
}

// Key setup needs a tunnel connected with a password; otherwise it refuses with 409.
func TestTunnelSetupKeyNeedsPasswordConnection(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "POST", "/api/settings/tunnel/setup-key", "{}")
	if code != http.StatusConflict {
		t.Fatalf("key login: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "PUT", "/api/settings/tunnel", `{"enabled":false,"host":"vps.example.com","port":22,"user":"tun","auth":"password","password":"pw","forwards":[{"remote_bind":"0.0.0.0","remote_port":443,"local_port":443}]}`); code != http.StatusOK {
		t.Fatalf("save: %d", code)
	}
	code, b = call20(t, mux, c, "POST", "/api/settings/tunnel/setup-key", "{}")
	if code != http.StatusConflict || !strings.Contains(string(b), "not connected") {
		t.Fatalf("not connected: %d %s", code, b)
	}
}
