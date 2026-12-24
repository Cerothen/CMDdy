package main

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/config"

	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

// Security: the help endpoint must only serve the embedded docs, never other files.
func TestServeHelpFile(t *testing.T) {
	ok := []string{"README.md", "README-linux.md", "CHANGELOG.md", "docs/index.md", "docs/screenshots/login.png"}
	for _, p := range ok {
		w := httptest.NewRecorder()
		serveHelpFile(w, httptest.NewRequest("GET", "/help-files/"+p, nil))
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Errorf("%s: code %d", p, w.Code)
		}
		if strings.HasSuffix(p, ".md") && w.Header().Get("Content-Type") != "text/markdown; charset=utf-8" {
			t.Errorf("%s: content-type %q", p, w.Header().Get("Content-Type"))
		}
		if strings.HasSuffix(p, ".png") && w.Header().Get("Content-Type") != "image/png" {
			t.Errorf("%s: content-type %q", p, w.Header().Get("Content-Type"))
		}
	}
	bad := []string{"main.go", "go.mod", "docs/../main.go", "docs/../../etc/passwd", "../config.yaml",
		"docs/%2e%2e/main.go", "frontend/templates/index.html", "docs/missing.md", "LICENSE", ""}
	for _, p := range bad {
		r := httptest.NewRequest("GET", "/help-files/x", nil)
		r.URL.Path = "/help-files/" + p
		w := httptest.NewRecorder()
		serveHelpFile(w, r)
		if w.Code != 404 {
			t.Errorf("%q: code %d, want 404", p, w.Code)
		}
	}
}

// Caddy executables are larger than other requests may be.
func TestAPIBodyLimit(t *testing.T) {
	if got := apiBodyLimit("/api/caddy/binaries/upload"); got <= plugins.MaxBinarySize {
		t.Errorf("Caddy upload limit = %d, want more than %d", got, plugins.MaxBinarySize)
	}
	for path, want := range map[string]int64{"/api/login": 64 << 10, "/api/hosts": 32 << 20, "/api/caddy/binaries/download": 32 << 20} {
		if got := apiBodyLimit(path); got != want {
			t.Errorf("%s: limit %d, want %d", path, got, want)
		}
	}
}

func TestAdminAPIFor(t *testing.T) {
	dir := t.TempDir()
	if got := adminAPIFor("http://127.0.0.1:12019", dir); got != "http://127.0.0.1:12019" {
		t.Errorf("custom address changed: %q", got)
	}
	got := adminAPIFor("http://localhost:2019/", dir)
	if unixSocketsWork(t.TempDir()) {
		if got != "unix/"+filepath.ToSlash(filepath.Join(dir, "caddy", "admin.sock")) {
			t.Errorf("default = %q, want unix socket", got)
		}
		if s := caddy.AdminSocket(got); s != filepath.Join(dir, "caddy", "admin.sock") {
			t.Errorf("socket path read back as %q", s)
		}
	} else if got != "http://localhost:2019" {
		t.Errorf("default without unix sockets = %q", got)
	}
	long := filepath.Join(dir, strings.Repeat("d", 120))
	if got := adminAPIFor("", long); got != "http://localhost:2019" {
		t.Errorf("long path = %q", got)
	}
}

func TestResolveDataDir(t *testing.T) {
	if got := resolveDataDir("rel"); !filepath.IsAbs(got) {
		t.Errorf("relative not made absolute: %q", got)
	}
	if got := resolveDataDir(""); !filepath.IsAbs(got) {
		t.Errorf("default not absolute: %q", got)
	}
}

func TestUITLSForOff(t *testing.T) {
	for _, v := range []string{"off", "FALSE", " no ", "http"} {
		if m := uiTLSFor(&config.Config{UITLS: v}, t.TempDir()); m != nil {
			t.Errorf("ui_tls=%q gave TLS", v)
		}
	}
	if m := uiTLSFor(&config.Config{}, t.TempDir()); m == nil {
		t.Error("default should set up the local CA")
	}
}

func TestUICSP(t *testing.T) {
	for _, d := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(uiCSP, d) {
			t.Errorf("CSP lacks %q", d)
		}
	}
	if strings.Contains(strings.SplitN(strings.SplitN(uiCSP, "script-src", 2)[1], ";", 2)[0], "unsafe") {
		t.Error("script-src allows unsafe sources")
	}
}
