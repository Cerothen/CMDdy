//go:build e2e

// Package e2e boots the real CMDdy binary with a real Caddy (built with the plugins
// CMDdy supports), configures hosts through the API, and sends traffic through Caddy
// to check that the generated configuration does what the UI promises.
//
// Run: test/caddy/build.sh once, then go test -tags e2e -v ./test/e2e
// (or set CADDY_FULL_BIN to another Caddy with the same plugins).
package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

type env struct {
	t         *testing.T
	ui        string // http://127.0.0.1:<port>
	httpPort  int
	httpsPort int
	client    *http.Client // signed-in admin
	backend   *httptest.Server
	dataDir   string
	install   install
	stop      func() // stops CMDdy and its Caddy
}

// usedPorts are the ports freePort has handed out.
var usedPorts sync.Map

// freePort picks a TCP port that is free on every address. It stays below the range
// that systems take outgoing ports from (32768 and up on Linux): any connection made
// before Caddy listens could otherwise take the port.
func freePort(t *testing.T) int {
	t.Helper()
	for range 100 {
		port := 20000 + rand.IntN(12000)
		if _, used := usedPorts.LoadOrStore(port, true); used {
			continue
		}
		if l, err := net.Listen("tcp", fmt.Sprintf(":%d", port)); err == nil {
			l.Close()
			return port
		}
	}
	t.Fatal("no free TCP port found")
	return 0
}

// install is a CMDdy program with its config file and data folder.
type install struct {
	bin, config, dataDir               string
	uiPort, httpPort, httpsPort, admin int
}

// buildCMDdy builds the CMDdy in dir.
func buildCMDdy(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "cmddy")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Dir = dir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// newInstall writes a config with free ports for the CMDdy at bin.
func newInstall(t *testing.T, bin string) install {
	t.Helper()
	caddyBin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	tmp := t.TempDir()
	hash, _ := bcrypt.GenerateFromPassword([]byte("e2e-admin-pw"), bcrypt.MinCost)
	in := install{bin: bin, config: filepath.Join(tmp, "config.yaml"), dataDir: filepath.Join(tmp, "data"),
		uiPort: freePort(t), httpPort: freePort(t), httpsPort: freePort(t), admin: freePort(t)}
	cfg := fmt.Sprintf(`username: admin
password_hash: %q
caddy_bin: %q
caddy_admin_api: http://127.0.0.1:%d
listen_addr: "127.0.0.1:%d"
ui_tls: "off"
http_port: %d
https_port: %d
`, hash, caddyBin, in.admin, in.uiPort, in.httpPort, in.httpsPort)
	if err := os.WriteFile(in.config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return in
}

// start builds CMDdy, writes a config and runs it until the test ends.
func start(t *testing.T) *env {
	t.Helper()
	return newInstall(t, buildCMDdy(t, filepath.Join("..", ".."))).run(t)
}

// run starts CMDdy and signs in. It runs until e.stop or the end of the test.
func (in install) run(t *testing.T) *env {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "cmddy.log")
	logf, _ := os.Create(logPath)
	cmd := exec.Command(in.bin, "--config", in.config, "--datadir", in.dataDir)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var e *env
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		kill := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
		_ = cmd.Wait()
		kill.Stop()
		logf.Close()
	})
	t.Cleanup(func() {
		// The Caddyfile is not on disk: read it from CMDdy while it still runs.
		cf := ""
		if t.Failed() && e != nil {
			cf = e.caddyfile()
		}
		stop()
		if t.Failed() {
			b, _ := os.ReadFile(logPath)
			t.Logf("cmddy log:\n%s", b)
			t.Logf("Caddyfile:\n%s", cf)
		}
	})

	jar, _ := cookiejar.New(nil)
	e = &env{t: t, ui: fmt.Sprintf("http://127.0.0.1:%d", in.uiPort), httpPort: in.httpPort, httpsPort: in.httpsPort,
		client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, dataDir: in.dataDir, install: in, stop: stop}
	e.backend = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "backend ok path=%s xff=%s", r.URL.Path, r.Header.Get("X-Forwarded-For"))
	}))
	t.Cleanup(e.backend.Close)

	deadline := time.Now().Add(30 * time.Second)
	for {
		if e.post("/api/login", map[string]string{"username": "admin", "password": "e2e-admin-pw"}) == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("CMDdy did not accept a sign-in within 30s")
		}
		time.Sleep(300 * time.Millisecond)
	}
	for {
		var st struct {
			Running bool `json:"running"`
		}
		e.getJSON("/api/status", &st)
		if st.Running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Caddy did not start within 30s")
		}
		e.post("/api/caddy/start", nil)
		time.Sleep(500 * time.Millisecond)
	}
	// "running" is reported once the process starts; wait for its admin API too.
	for {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", in.admin), time.Second); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Caddy's admin API did not answer within 30s")
		}
		time.Sleep(200 * time.Millisecond)
	}
	return e
}

// with returns a copy of e that reports failures on t (a subtest), so a failing
// helper stops only that subtest.
func (e *env) with(t *testing.T) *env {
	c := *e
	c.t = t
	return &c
}

func (e *env) do(method, path string, body any) (int, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ui+path, rd)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *env) post(path string, body any) int { c, _ := e.do(http.MethodPost, path, body); return c }

func (e *env) getJSON(path string, v any) {
	e.t.Helper()
	_, b := e.do(http.MethodGet, path, nil)
	_ = json.Unmarshal(b, v)
}

// caddyfile returns the generated Caddyfile (CMDdy keeps it in the database, not on disk).
func (e *env) caddyfile() string {
	_, b := e.do(http.MethodGet, "/api/caddyfile/export", nil)
	return string(b)
}

// apply reloads Caddy with the current configuration and fails the test if Caddy rejects it.
func (e *env) apply() {
	e.t.Helper()
	if c, b := e.do(http.MethodPost, "/api/caddy/reload", nil); c != http.StatusOK {
		e.t.Fatalf("apply: %d %s", c, b)
	}
	time.Sleep(300 * time.Millisecond)
}

// createHost makes a reverse proxy host for name pointing at the test backend.
func (e *env) createHost(name string, extra map[string]any) int64 {
	e.t.Helper()
	u := strings.TrimPrefix(e.backend.URL, "http://")
	host, port, _ := net.SplitHostPort(u)
	h := map[string]any{"name": name, "hostnames": name, "type": "reverse_proxy", "enabled": true,
		"port_80": true, "port_443": false, "dest_scheme": "http", "dest_host": host, "dest_port": port}
	for k, v := range extra {
		h[k] = v
	}
	c, b := e.do(http.MethodPost, "/api/hosts", h)
	if c != http.StatusCreated {
		e.t.Fatalf("create host %s: %d %s", name, c, b)
	}
	var out struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(b, &out)
	return out.ID
}

// visit sends a request through Caddy with the given Host header.
func (e *env) visit(host, path string, hdr map[string]string) (int, string) {
	e.t.Helper()
	code, body, err := e.tryVisit(host, path, hdr)
	if err != nil {
		e.t.Fatalf("visit %s%s: %v", host, path, err)
	}
	return code, body
}

// tryVisit is visit that returns the error (e.g. when Caddy aborts the connection).
func (e *env) tryVisit(host, path string, hdr map[string]string) (int, string, error) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", e.httpPort, path), nil)
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

// create POSTs body to path, expects 200 or 201 and returns the new object's id.
func (e *env) create(path string, body any) int64 {
	e.t.Helper()
	c, b := e.do(http.MethodPost, path, body)
	if c != http.StatusCreated && c != http.StatusOK {
		e.t.Fatalf("POST %s: %d %s", path, c, b)
	}
	var out struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(b, &out)
	if out.ID == 0 {
		e.t.Fatalf("POST %s: no id in %s", path, b)
	}
	return out.ID
}

// put sends body to path and fails unless the answer is 200.
func (e *env) put(path string, body any) {
	e.t.Helper()
	if c, b := e.do(http.MethodPut, path, body); c != http.StatusOK {
		e.t.Fatalf("PUT %s: %d %s", path, c, b)
	}
}

// server starts a test HTTP server answering with its name and the request path.
func server(t *testing.T, name string) (*httptest.Server, string, string) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s path=%s", name, r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	return srv, host, port
}

func TestEndToEnd(t *testing.T) {
	e := start(t)

	t.Run("reverse proxy", func(t *testing.T) {
		e := e.with(t)
		e.createHost("proxy.e2e.test", nil)
		e.apply()
		code, body := e.visit("proxy.e2e.test", "/hello", nil)
		if code != http.StatusOK || !strings.Contains(body, "backend ok path=/hello") {
			t.Fatalf("got %d %q", code, body)
		}
	})

	t.Run("IP block list", func(t *testing.T) {
		e := e.with(t)
		e.createHost("blocked.e2e.test", map[string]any{"ip_match_type": "remote_ip", "ip_match_not": true, "ip_match_values": "127.0.0.1"})
		e.apply()
		if code, _ := e.visit("blocked.e2e.test", "/", nil); code != http.StatusForbidden {
			t.Fatalf("blocked client got %d, want 403", code)
		}
	})

	t.Run("IP allow list", func(t *testing.T) {
		e := e.with(t)
		e.createHost("allow.e2e.test", map[string]any{"ip_match_type": "remote_ip", "ip_match_values": "127.0.0.1"})
		e.createHost("deny.e2e.test", map[string]any{"ip_match_type": "remote_ip", "ip_match_values": "192.0.2.10"})
		e.apply()
		if code, _ := e.visit("allow.e2e.test", "/", nil); code != http.StatusOK {
			t.Errorf("allowed client got %d", code)
		}
		if code, _ := e.visit("deny.e2e.test", "/", nil); code != http.StatusForbidden {
			t.Errorf("client outside the allow list got %d, want 403", code)
		}
		// A spoofed X-Forwarded-For must not get around the list.
		if code, _ := e.visit("deny.e2e.test", "/", map[string]string{"X-Forwarded-For": "192.0.2.10"}); code != http.StatusForbidden {
			t.Errorf("spoofed X-Forwarded-For got %d, want 403", code)
		}
	})

	t.Run("rate limit plugin", func(t *testing.T) {
		e := e.with(t)
		e.createHost("rate.e2e.test", map[string]any{"rate_limit": map[string]any{"mode": "custom",
			"zones": []map[string]any{{"name": "e2e", "key": "ip", "events": 3, "window_sec": 60}}}})
		e.apply()
		var codes []int
		for i := 0; i < 5; i++ {
			c, _ := e.visit("rate.e2e.test", "/", nil)
			codes = append(codes, c)
		}
		if codes[0] != 200 || codes[2] != 200 || codes[3] != http.StatusTooManyRequests || codes[4] != http.StatusTooManyRequests {
			t.Fatalf("codes %v, want 3x200 then 429", codes)
		}
	})

	t.Run("web application firewall plugin", func(t *testing.T) {
		e := e.with(t)
		e.createHost("waf.e2e.test", map[string]any{"waf": map[string]any{"mode": "block"}})
		e.apply()
		if code, _ := e.visit("waf.e2e.test", "/products?id=7", nil); code != http.StatusOK {
			t.Errorf("normal request got %d", code)
		}
		attacks := map[string]string{
			"sql injection":  "/products?id=1%27%20OR%20%271%27=%271",
			"xss":            "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
			"path traversal": "/download?file=../../../../etc/passwd",
			"shell":          "/ping?host=127.0.0.1;cat%20/etc/passwd",
		}
		for name, p := range attacks {
			if code, _ := e.visit("waf.e2e.test", p, nil); code != http.StatusForbidden {
				t.Errorf("%s got %d, want 403", name, code)
			}
		}
	})

	t.Run("basic auth", func(t *testing.T) {
		e := e.with(t)
		c, b := e.do(http.MethodPost, "/api/basic-auth", map[string]any{"name": "e2e", "source_type": "inline",
			"users": []map[string]string{{"username": "alice", "password": "correct horse"}}})
		if c != http.StatusCreated && c != http.StatusOK {
			t.Fatalf("create basic auth group: %d %s", c, b)
		}
		var g struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(b, &g)
		e.createHost("auth.e2e.test", map[string]any{"basic_auth_group_id": g.ID})
		e.apply()
		if code, _ := e.visit("auth.e2e.test", "/", nil); code != http.StatusUnauthorized {
			t.Errorf("no credentials got %d, want 401", code)
		}
		bad := "Basic " + b64("alice:wrong")
		if code, _ := e.visit("auth.e2e.test", "/", map[string]string{"Authorization": bad}); code != http.StatusUnauthorized {
			t.Errorf("wrong password got %d, want 401", code)
		}
		good := "Basic " + b64("alice:correct horse")
		if code, _ := e.visit("auth.e2e.test", "/", map[string]string{"Authorization": good}); code != http.StatusOK {
			t.Errorf("right password got %d, want 200", code)
		}
	})

	t.Run("host without routes sends every path to its backend", func(t *testing.T) {
		e := e.with(t)
		e.createHost("plain.e2e.test", nil)
		e.apply()
		for _, p := range []string{"/", "/a/b", "/api/x"} {
			if code, body := e.visit("plain.e2e.test", p, nil); code != http.StatusOK || !strings.Contains(body, "backend ok path="+p) {
				t.Errorf("%s: got %d %q", p, code, body)
			}
		}
	})

	t.Run("host with routes", func(t *testing.T) {
		e := e.with(t)
		_, apiHost, apiPort := server(t, "api-backend")
		id := e.createHost("routes.e2e.test", nil)
		routes := fmt.Sprintf("/api/hosts/%d/routes", id)
		route := func(path string, extra map[string]any) {
			r := map[string]any{"path_matcher": path, "type": "reverse_proxy", "dest_scheme": "http", "dest_host": apiHost, "dest_port": apiPort}
			for k, v := range extra {
				r[k] = v
			}
			e.create(routes, r)
		}
		route("/api/*", nil)
		route("/off/*", map[string]any{"disabled": true})
		route("/private/*", map[string]any{"access_override": true,
			"access": map[string]any{"ip_match_type": "remote_ip", "ip_match_values": "192.0.2.10"}})
		e.apply()
		for p, want := range map[string]string{
			"/api/v1":   "api-backend path=/api/v1",
			"/home":     "backend ok path=/home",
			"/off/page": "backend ok path=/off/page", // a disabled route is left out
		} {
			if code, body := e.visit("routes.e2e.test", p, nil); code != http.StatusOK || !strings.Contains(body, want) {
				t.Errorf("%s: got %d %q, want %q", p, code, body, want)
			}
		}
		if code, _ := e.visit("routes.e2e.test", "/private/x", nil); code != http.StatusForbidden {
			t.Errorf("route with its own IP allow list got %d, want 403", code)
		}
	})

	t.Run("forward auth", func(t *testing.T) {
		e := e.with(t)
		auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-E2E-Token") == "letmein" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(auth.Close)
		fa := e.create("/api/forward-auth", map[string]any{"name": "e2e-auth", "url": auth.URL, "auth_path": "/verify", "health_check": false})
		e.createHost("fa.e2e.test", map[string]any{"forward_auth_id": fa, "auth_bypass_paths": "/public/*"})
		e.apply()
		if code, _ := e.visit("fa.e2e.test", "/", nil); code != http.StatusUnauthorized {
			t.Errorf("no token got %d, want 401", code)
		}
		if code, body := e.visit("fa.e2e.test", "/", map[string]string{"X-E2E-Token": "letmein"}); code != http.StatusOK || !strings.Contains(body, "backend ok") {
			t.Errorf("accepted token got %d %q", code, body)
		}
		if code, _ := e.visit("fa.e2e.test", "/public/logo.png", nil); code != http.StatusOK {
			t.Errorf("bypass path got %d, want 200", code)
		}
	})

	t.Run("IP access lists", func(t *testing.T) {
		e := e.with(t)
		deny := e.create("/api/access-lists", map[string]any{"name": "e2e-deny", "default_action": "allow", "deny_action": "403",
			"rules": []map[string]string{{"action": "deny", "type": "ip", "value": "127.0.0.1"}}})
		allow := e.create("/api/access-lists", map[string]any{"name": "e2e-allow", "default_action": "deny", "deny_action": "403",
			"rules": []map[string]string{{"action": "allow", "type": "ip", "value": "127.0.0.1"}}})
		e.createHost("acl-deny.e2e.test", map[string]any{"access_list_id": deny})
		e.createHost("acl-allow.e2e.test", map[string]any{"access_list_id": allow})
		e.apply()
		if code, _ := e.visit("acl-deny.e2e.test", "/", nil); code != http.StatusForbidden {
			t.Errorf("denied by list got %d, want 403", code)
		}
		if code, _ := e.visit("acl-allow.e2e.test", "/", nil); code != http.StatusOK {
			t.Errorf("allowed by list got %d, want 200", code)
		}
	})

	t.Run("fail2ban ban file", func(t *testing.T) {
		e := e.with(t)
		// Loopback is whitelisted by default; the test client is 127.0.0.1.
		e.put("/api/threat/settings", map[string]any{"ignore_lan": false})
		t.Cleanup(func() { e.put("/api/threat/settings", map[string]any{"ignore_lan": true}) })
		dir := t.TempDir()
		banned, clean := filepath.Join(dir, "banned.txt"), filepath.Join(dir, "clean.txt")
		if err := os.WriteFile(banned, []byte("127.0.0.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(clean, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		e.createHost("f2b.e2e.test", map[string]any{"fail2ban_enabled": true, "fail2ban_file": banned})
		e.createHost("f2b-ok.e2e.test", map[string]any{"fail2ban_enabled": true, "fail2ban_file": clean})
		e.apply()
		if code, _ := e.visit("f2b-ok.e2e.test", "/", nil); code != http.StatusOK {
			t.Errorf("client not in the ban file got %d, want 200", code)
		}
		// A banned client's connection is aborted.
		if code, body, err := e.tryVisit("f2b.e2e.test", "/", nil); err == nil && code == http.StatusOK {
			t.Errorf("banned client was served: %d %q", code, body)
		}
	})

	t.Run("web application firewall detect mode only logs", func(t *testing.T) {
		e := e.with(t)
		e.createHost("waf-detect.e2e.test", map[string]any{"waf": map[string]any{"mode": "detect"}})
		e.apply()
		if code, _ := e.visit("waf-detect.e2e.test", "/products?id=1%27%20OR%20%271%27=%271", nil); code != http.StatusOK {
			t.Errorf("detect mode blocked a request: %d", code)
		}
	})

	t.Run("global firewall is inherited by hosts", func(t *testing.T) {
		e := e.with(t)
		var prev map[string]any
		e.getJSON("/api/threat/waf", &prev)
		t.Cleanup(func() { e.put("/api/threat/waf", prev) })
		e.put("/api/threat/waf", map[string]any{"mode": "block", "paranoia": 1, "anomaly_threshold": 5})
		e.createHost("waf-inherit.e2e.test", nil)
		e.apply()
		if code, _ := e.visit("waf-inherit.e2e.test", "/", nil); code != http.StatusOK {
			t.Errorf("normal request got %d", code)
		}
		if code, _ := e.visit("waf-inherit.e2e.test", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", nil); code != http.StatusForbidden {
			t.Errorf("attack on a host inheriting the global firewall got %d, want 403", code)
		}
	})

	t.Run("global settings: unknown hosts", func(t *testing.T) {
		e := e.with(t)
		t.Cleanup(func() {
			e.put("/api/settings", map[string]any{"unknown_host_action": "none"})
			e.apply()
		})
		e.createHost("known.e2e.test", nil)
		e.put("/api/settings", map[string]any{"unknown_host_action": "404"})
		e.apply()
		if code, _ := e.visit("nobody.e2e.test", "/", nil); code != http.StatusNotFound {
			t.Errorf("unknown host with action 404 got %d", code)
		}
		if code, _ := e.visit("known.e2e.test", "/", nil); code != http.StatusOK {
			t.Errorf("known host got %d", code)
		}
		e.put("/api/settings", map[string]any{"unknown_host_action": "redirect", "unknown_host_redirect_url": "https://example.com/landing"})
		e.apply()
		if code, _ := e.visit("nobody.e2e.test", "/", nil); code < 300 || code > 308 {
			t.Errorf("unknown host with action redirect got %d, want a redirect", code)
		}
	})

	t.Run("configuration injection is refused", func(t *testing.T) {
		e := e.with(t)
		u := strings.TrimPrefix(e.backend.URL, "http://")
		host, port, _ := net.SplitHostPort(u)
		for name, h := range map[string]map[string]any{
			"hostname":  {"hostnames": "x.e2e.test {\n}\nevil.test {\n\trespond pwned\n"},
			"dest host": {"hostnames": "y.e2e.test", "dest_host": "127.0.0.1\n}\nevil.test {"},
			"port":      {"hostnames": "z.e2e.test", "dest_port": "80 {"},
		} {
			body := map[string]any{"name": "inj", "type": "reverse_proxy", "enabled": true, "port_80": true,
				"dest_scheme": "http", "dest_host": host, "dest_port": port}
			for k, v := range h {
				body[k] = v
			}
			if c, b := e.do(http.MethodPost, "/api/hosts", body); c != http.StatusBadRequest {
				t.Errorf("%s with Caddyfile syntax: got %d %s, want 400", name, c, b)
			}
		}
		e.createHost("safe.e2e.test", nil) // so Caddy listens even when this subtest runs alone
		e.apply()
		if _, body := e.visit("evil.test", "/", nil); strings.Contains(body, "pwned") {
			t.Fatal("injected site block is live")
		}
	})

	t.Run("web UI security headers", func(t *testing.T) {
		e := e.with(t)
		resp, err := http.Get(e.ui + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options"} {
			if resp.Header.Get(h) == "" {
				t.Errorf("missing %s", h)
			}
		}
		if resp.Header.Get("X-Frame-Options") == "" && !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors") {
			t.Error("UI can be framed (no X-Frame-Options or frame-ancestors)")
		}
	})

	t.Run("data folder permissions", func(t *testing.T) {
		e := e.with(t)
		for _, f := range []string{"secret.key", "cmddy.db", "Caddyfile"} {
			st, err := os.Stat(filepath.Join(e.dataDir, f))
			if err != nil {
				t.Errorf("%s: %v", f, err)
				continue
			}
			if st.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s is readable by others: %v", f, st.Mode().Perm())
			}
		}
	})
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
