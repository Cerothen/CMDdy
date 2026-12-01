//go:build e2e

package e2e

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// toggle is a test server whose health endpoint (and every other path) fails while down.
type toggle struct {
	srv        *httptest.Server
	down       atomic.Bool
	host, port string
}

func newToggle(t *testing.T, name string, handle func(w http.ResponseWriter, r *http.Request)) *toggle {
	tg := &toggle{}
	tg.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tg.down.Load() {
			http.Error(w, name+" down", http.StatusServiceUnavailable)
			return
		}
		if handle != nil {
			handle(w, r)
			return
		}
		fmt.Fprintf(w, "%s ok path=%s", name, r.URL.Path)
	}))
	t.Cleanup(tg.srv.Close)
	tg.host, tg.port, _ = net.SplitHostPort(strings.TrimPrefix(tg.srv.URL, "http://"))
	return tg
}

// waitOverall polls CMDdy's health API until the host's overall state is want.
func (e *env) waitOverall(id int64, want string) map[string]any {
	e.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var st map[string]any
	for time.Now().Before(deadline) {
		var all map[string]map[string]any
		e.getJSON("/api/health", &all)
		st = all[fmt.Sprint(id)]
		if st != nil && st["overall"] == want {
			return st
		}
		time.Sleep(time.Second)
	}
	e.t.Fatalf("host %d never became %s: %+v", id, want, st)
	return nil
}

// waitVisit retries a request until the answer has the wanted status and body text.
func (e *env) waitVisit(host, path string, hdr map[string]string, code int, text string) {
	e.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var c int
	var b string
	for time.Now().Before(deadline) {
		c, b, _ = e.tryVisit(host, path, hdr)
		if c == code && strings.Contains(b, text) {
			return
		}
		time.Sleep(time.Second)
	}
	e.t.Fatalf("%s%s: got %d %q, want %d with %q", host, path, c, b, code, text)
}

// Caddy runs the HTTP and sign-in checks; CMDdy reads the results and Caddy serves the
// sign-in unavailable and backend down pages without a reload.
func TestCaddyHealthAndForwardAuth(t *testing.T) {
	e := start(t)
	tok := map[string]string{"X-E2E-Token": "letmein"}
	app := newToggle(t, "app", nil)
	api := newToggle(t, "api", nil)
	auth := newToggle(t, "auth", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" || r.Header.Get("X-E2E-Token") == "letmein" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	// Short intervals so the test sees each change quickly (the sign-in server follows the global interval).
	var gs map[string]any
	e.getJSON("/api/health/settings", &gs)
	gs["interval_sec"], gs["timeout_sec"] = 5, 2
	e.put("/api/health/settings", gs)
	fa := e.create("/api/forward-auth", map[string]any{"name": "e2e-caddy-auth", "url": auth.srv.URL, "auth_path": "/verify",
		"health_check": true, "preset": "authelia"})
	host := map[string]any{"name": "hc.e2e.test", "hostnames": "hc.e2e.test", "type": "reverse_proxy", "enabled": true,
		"port_80": true, "dest_scheme": "http", "dest_host": app.host, "dest_port": app.port, "forward_auth_id": fa,
		"health": map[string]any{"mode": "http", "target": "/healthz", "interval_sec": 5, "timeout_sec": 2, "down_page": "on"}}
	id := e.create("/api/hosts", host)
	e.create(fmt.Sprintf("/api/hosts/%d/routes", id), map[string]any{"path_matcher": "/api/*", "type": "reverse_proxy",
		"dest_scheme": "http", "dest_host": api.host, "dest_port": api.port,
		"health": map[string]any{"mode": "http", "target": "/health", "interval_sec": 5, "timeout_sec": 2}})
	e.apply()

	cf, _ := os.ReadFile(filepath.Join(e.dataDir, "Caddyfile"))
	if !strings.Contains(string(cf), "health_uri /healthz") || !strings.Contains(string(cf), "auth-"+fmt.Sprint(fa)) {
		t.Fatalf("generated configuration lacks the Caddy checks:\n%s", cf)
	}
	if code, _ := e.visit("hc.e2e.test", "/", nil); code != http.StatusUnauthorized {
		t.Errorf("no token got %d, want 401", code)
	}
	if code, body := e.visit("hc.e2e.test", "/x", tok); code != http.StatusOK || !strings.Contains(body, "app ok path=/x") {
		t.Fatalf("signed in got %d %q", code, body)
	}
	st := e.waitOverall(id, "up")
	if st["checked_by"] != "caddy" {
		t.Errorf("all up: %+v", st)
	}
	// The sign-in server's first result can come a poll after the host's.
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(time.Second) {
		var all map[string]map[string]any
		e.getJSON("/api/health", &all)
		if st = all[fmt.Sprint(id)]; st != nil && st["auth_state"] == "up" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sign-in server never reported up: %+v", st)
		}
	}

	t.Run("route down is a partial outage", func(t *testing.T) {
		e := e.with(t)
		api.down.Store(true)
		e.waitOverall(id, "partial")
		if code, body := e.visit("hc.e2e.test", "/x", tok); code != http.StatusOK || !strings.Contains(body, "app ok") {
			t.Errorf("host path during a route outage: %d %q", code, body)
		}
		api.down.Store(false)
		e.waitOverall(id, "up")
	})

	t.Run("sign-in server down shows the sign-in page", func(t *testing.T) {
		e := e.with(t)
		auth.down.Store(true)
		e.waitVisit("hc.e2e.test", "/x", tok, http.StatusServiceUnavailable, "Sign-in temporarily unavailable")
		e.waitOverall(id, "auth_down")
		auth.down.Store(false)
		e.waitVisit("hc.e2e.test", "/x", tok, http.StatusOK, "app ok")
		e.waitOverall(id, "up")
	})

	t.Run("backend down shows the backend page", func(t *testing.T) {
		e := e.with(t)
		app.down.Store(true)
		e.waitOverall(id, "down")
		code, body := e.visit("hc.e2e.test", "/x", tok)
		if code != http.StatusServiceUnavailable || strings.Contains(body, "Sign-in") || !strings.Contains(body, "hc.e2e.test") {
			t.Errorf("backend down: %d %q", code, body)
		}
		app.down.Store(false)
		e.waitVisit("hc.e2e.test", "/x", tok, http.StatusOK, "app ok")
		e.waitOverall(id, "up")
	})
}
