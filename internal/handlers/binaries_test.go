package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/plugins"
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

// wafBinariesServer configures a WAF host and two fake Caddy builds in data/bin, one
// with the Coraza WAF module (caddy_full_...) and one without (caddy_bare_...).
func wafBinariesServer(t *testing.T) (*Handler, *http.ServeMux, *http.Cookie) {
	t.Helper()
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
	return h, mux, login(t, mux, "superadmin", "secret123")
}

// Administrators can download a stored binary; other names and other users are refused.
func TestDownloadBinary(t *testing.T) {
	h, mux, ck := wafBinariesServer(t)
	const name = "caddy_full_20990101-000000"
	get := func(name string, ck *http.Cookie) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, wafReq(http.MethodGet, "/api/caddy/binaries/"+name+"/download", "", ck))
		return rec
	}
	want, err := os.ReadFile(filepath.Join(h.plugins.BinDir(), name))
	if err != nil {
		t.Fatal(err)
	}
	rec := get(name, ck)
	if rec.Code != http.StatusOK || rec.Body.String() != string(want) {
		t.Fatalf("download: %d %q", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="`+name+`"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if rec := get("caddy_std_20990101-000000", ck); rec.Code != http.StatusNotFound {
		t.Errorf("missing build: %d", rec.Code)
	}
	if rec := get("..%2F..%2Fconfig.yaml", ck); rec.Code != http.StatusBadRequest {
		t.Errorf("bad binary name: %d", rec.Code)
	}
	if code, out := jsonCall(mux, ck, http.MethodPost, "/api/users", `{"username":"bob","password":"bob-password-1","role":"viewer"}`); code != http.StatusCreated {
		t.Fatalf("create viewer: %d %v", code, out)
	}
	if rec := get(name, login(t, mux, "bob", "bob-password-1")); rec.Code != http.StatusForbidden {
		t.Errorf("viewer download: %d", rec.Code)
	}
}

// A caddy_bin changed in config.yaml is picked up without a restart, and used when there
// was no Caddy before.
func TestYamlCaddyBinPickedUp(t *testing.T) {
	h, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	dir := t.TempDir()
	gs, err := h.db.GetGlobalSettings()
	if err != nil {
		t.Fatal(err)
	}
	gs.AutoStartCaddy = false // the file below is not a real Caddy
	if err := h.db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing-caddy")
	h.yamlBin = missing
	h.useBinary(missing)
	cfg := filepath.Join(dir, "config.yaml")
	write := func(bin string) {
		if err := os.WriteFile(cfg, []byte("caddy_bin: '"+bin+"'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(missing)
	h.SetConfigFile(cfg)
	if h.CaddyAvailable() {
		t.Fatal("missing caddy_bin reported as available")
	}
	_, out := jsonCall(mux, ck, http.MethodGet, "/api/caddy/binaries", "")
	if !strings.Contains(fmt.Sprint(out["yaml_bin_problem"]), "doesn't exist") {
		t.Errorf("problem = %v", out["yaml_bin_problem"])
	}
	bin := filepath.Join(dir, "caddy.exe")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(bin)
	if !h.CaddyAvailable() || h.supervisor.CaddyBin() != bin {
		t.Fatalf("new caddy_bin not used: %s", h.supervisor.CaddyBin())
	}
	if p := h.caddyProblem(); p != "" {
		t.Errorf("problem with a usable caddy_bin: %s", p)
	}
}

func TestExecutableProblem(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix permissions and an account they apply to")
	}
	dir := filepath.Join(t.TempDir(), "closed")
	bin := filepath.Join(dir, "sub", "caddy")
	if err := os.MkdirAll(filepath.Dir(bin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := executableProblem(bin); !strings.Contains(p, "is not executable for") {
		t.Errorf("without the execute bit: %q", p)
	}
	if err := os.Chmod(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if p := executableProblem(bin); p != "" {
		t.Errorf("usable file: %q", p)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if p := executableProblem(bin); !strings.Contains(p, "no access to the folder "+dir+",") {
		t.Errorf("closed folder: %q", p)
	}
}

// jsonCall sends a request and decodes the JSON answer.
func jsonCall(mux *http.ServeMux, ck *http.Cookie, method, path, body string) (int, map[string]any) {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, wafReq(method, path, body, ck))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// Switching to a build that lacks a plugin a configured feature needs asks first and
// names the plugin; once allowed, the switch goes through and reports what is left out.
func TestSelectBinaryWarnsAboutLostPlugins(t *testing.T) {
	h, mux, ck := wafBinariesServer(t)
	put := func(body string) (int, map[string]any) {
		return jsonCall(mux, ck, http.MethodPut, "/api/caddy/binary", body)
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

// Before a build, the check names the features a build of the enabled plugins would
// leave out. A build started with auto_apply switches to the new binary when done,
// unless it would leave features out without allow_missing.
func TestBuildCheckAndAutoApply(t *testing.T) {
	h, mux, ck := wafBinariesServer(t)
	if code, out := jsonCall(mux, ck, http.MethodPut, "/api/caddy/binary", `{"name":"caddy_full_20990101-000000"}`); code != http.StatusOK {
		t.Fatalf("select full build: %d %v", code, out)
	}
	code, out := jsonCall(mux, ck, http.MethodGet, "/api/plugins/build/check", "")
	if code != http.StatusOK || !strings.Contains(fmt.Sprint(out["missing"]), "coraza") {
		t.Fatalf("check without the WAF plugin: %d %v", code, out)
	}
	if err := h.plugins.AddPlugin("github.com/corazawaf/coraza-caddy/v2", "v2.0.0"); err != nil {
		t.Fatal(err)
	}
	if code, out := jsonCall(mux, ck, http.MethodGet, "/api/plugins/build/check", ""); code != http.StatusOK || fmt.Sprint(out["missing"]) != "[]" {
		t.Fatalf("check with the WAF plugin: %d %v", code, out)
	}

	h.buildJob.build = func([]string, bool, io.Writer) (plugins.BuildResult, error) {
		return plugins.BuildResult{Name: "caddy_bare_20990101-000000", Path: filepath.Join(h.plugins.BinDir(), "caddy_bare_20990101-000000")}, nil
	}
	build := func(body string) map[string]any {
		t.Helper()
		if code, out := jsonCall(mux, ck, http.MethodPost, "/api/plugins/build", body); code != http.StatusAccepted {
			t.Fatalf("start build %s: %d %v", body, code, out)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			_, st := jsonCall(mux, ck, http.MethodGet, "/api/plugins/build", "")
			if st["state"] == "done" {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("build state %v, want done", st["state"])
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	st := build(`{"auto_apply":true}`)
	if st["activated"] != false || !strings.Contains(fmt.Sprint(st["apply_error"]), "Web application firewall") {
		t.Fatalf("auto apply that loses features: %v", st)
	}
	if !strings.HasSuffix(h.supervisor.CaddyBin(), "caddy_full_20990101-000000") {
		t.Errorf("refused auto apply changed the binary to %s", h.supervisor.CaddyBin())
	}
	st = build(`{"auto_apply":true,"allow_missing":true}`)
	if st["activated"] != true || st["apply_error"] != "" || !strings.Contains(fmt.Sprint(st["disabled"]), "waf") {
		t.Fatalf("allowed auto apply: %v", st)
	}
	if gs, _ := h.db.GetGlobalSettings(); gs == nil || gs.CaddyBinary != "caddy_bare_20990101-000000" {
		t.Errorf("auto applied selection not saved: %+v", gs)
	}
}
