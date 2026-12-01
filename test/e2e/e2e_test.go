//go:build e2e

// Package e2e boots the real CMDdy binary with a real Caddy (built with the plugins
// CMDdy supports), configures hosts through the API, and sends traffic through Caddy
// to check that the generated configuration does what the UI promises.
//
// Run: CADDY_FULL_BIN=/path/to/caddy go test -tags e2e -v ./test/e2e
package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type env struct {
	t        *testing.T
	ui       string // http://127.0.0.1:<port>
	httpPort int
	client   *http.Client // signed-in admin
	backend  *httptest.Server
	dataDir  string
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// start builds CMDdy, writes a config and runs it until the test ends.
func start(t *testing.T) *env {
	t.Helper()
	caddyBin := os.Getenv("CADDY_FULL_BIN")
	if caddyBin == "" {
		t.Skip("CADDY_FULL_BIN not set")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "cmddy")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("e2e-admin-pw"), bcrypt.MinCost)
	uiPort, httpPort, httpsPort, adminPort := freePort(t), freePort(t), freePort(t), freePort(t)
	cfg := fmt.Sprintf(`username: admin
password_hash: %q
caddy_bin: %q
caddy_admin_api: http://127.0.0.1:%d
listen_addr: "127.0.0.1:%d"
ui_tls: "off"
http_port: %d
https_port: %d
`, hash, caddyBin, adminPort, uiPort, httpPort, httpsPort)
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(tmp, "data")
	logf, _ := os.Create(filepath.Join(tmp, "cmddy.log"))
	cmd := exec.Command(bin, "--config", cfgPath, "--datadir", dataDir)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		logf.Close()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(tmp, "cmddy.log"))
			t.Logf("cmddy log:\n%s", b)
			if cf, err := os.ReadFile(filepath.Join(dataDir, "Caddyfile")); err == nil {
				t.Logf("Caddyfile:\n%s", cf)
			}
		}
	})

	jar, _ := cookiejar.New(nil)
	e := &env{t: t, ui: fmt.Sprintf("http://127.0.0.1:%d", uiPort), httpPort: httpPort,
		client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, dataDir: dataDir}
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
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", e.httpPort, path), nil)
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}).Do(req)
	if err != nil {
		e.t.Fatalf("visit %s%s: %v", host, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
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
