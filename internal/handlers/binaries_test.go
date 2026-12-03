package handlers

import (
	"net/http"
	"strings"
	"testing"
)

// Uploads that aren't Caddy are refused; module listing only takes known binaries.
func TestUploadBinaryRejectsJunk(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "POST", "/api/caddy/binaries/upload", "MZ this is not caddy")
	if code != http.StatusBadRequest || !strings.Contains(string(b), "not a Caddy executable") {
		t.Fatalf("junk upload: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "GET", "/api/caddy/binaries/modules?name=../../etc/passwd", ""); code != http.StatusNotFound {
		t.Errorf("bad binary name: %d", code)
	}
	if code, _ := call20(t, mux, c, "GET", "/api/caddy/binaries/modules?name=caddy_std_20990101-000000", ""); code != http.StatusNotFound {
		t.Errorf("missing build: %d", code)
	}
}

// Cancelling with no build running is refused.
func TestCancelBuildIdle(t *testing.T) {
	mux, c := round20Server(t)
	if code, b := call20(t, mux, c, "POST", "/api/plugins/build/cancel", ""); code != http.StatusConflict {
		t.Fatalf("cancel idle: %d %s", code, b)
	}
}
