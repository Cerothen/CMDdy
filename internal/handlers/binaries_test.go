package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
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

// Switching to a build that lacks a plugin a configured feature needs asks first and
// names the plugin; once allowed, the switch goes through and reports what is left out.
func TestSelectBinaryWarnsAboutLostPlugins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Caddy is a shell script")
	}
	h, mux := routeTestServer(t)
	if err := h.db.SaveWAFSettings(models.WAFSettings{Mode: "detect", Paranoia: 1, AnomalyThreshold: 5}); err != nil {
		t.Fatal(err)
	}
	host := &models.Host{Name: "Shop", Hostnames: "shop.example.com", Type: "reverse_proxy", Enabled: true,
		WAF: models.WAFSettings{Mode: "block", Paranoia: 1}}
	if _, err := h.db.CreateHost(host); err != nil {
		t.Fatal(err)
	}
	dir := h.plugins.BinDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := func(name string, mods ...string) {
		script := "#!/bin/sh\nprintf '%s\\n' http.handlers.reverse_proxy " + strings.Join(mods, " ") + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fake("caddy_full_20990101-000000", "http.handlers.waf")
	fake("caddy_bare_20990101-000000")
	ck := login(t, mux, "superadmin", "secret123")
	put := func(body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, wafReq(http.MethodPut, "/api/caddy/binary", body, ck))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, out := put(`{"name":"caddy_full_20990101-000000"}`); code != http.StatusOK {
		t.Fatalf("select full build: %d %v", code, out)
	}
	code, out := put(`{"name":"caddy_bare_20990101-000000"}`)
	if code != http.StatusConflict || out["code"] != "missing_plugins" || !strings.Contains(fmt.Sprint(out["missing"]), "coraza") {
		t.Fatalf("switch to bare build: %d %v", code, out)
	}
	if !strings.HasSuffix(h.supervisor.CaddyBin(), "caddy_full_20990101-000000") {
		t.Errorf("refused switch changed the binary to %s", h.supervisor.CaddyBin())
	}
	code, out = put(`{"name":"caddy_bare_20990101-000000","allow_missing":true}`)
	if code != http.StatusOK || !strings.Contains(fmt.Sprint(out["disabled"]), "waf") {
		t.Fatalf("allowed switch: %d %v", code, out)
	}
	if gs, _ := h.db.GetGlobalSettings(); gs == nil || gs.CaddyBinary != "caddy_bare_20990101-000000" {
		t.Errorf("selection not saved: %+v", gs)
	}
}
