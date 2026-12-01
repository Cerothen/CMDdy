package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/plugins"
	"golang.org/x/crypto/bcrypt"
)

// TestSetupCaddyBuild covers the setup guide's background build: a failure that can
// be retried, then a success that activates the new binary.
func TestSetupCaddyBuild(t *testing.T) {
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	gs, err := db.GetGlobalSettings()
	if err != nil {
		t.Fatal(err)
	}
	gs.AutoStartCaddy = false // the fake binary must not be started
	if err := db.SaveSupervisorSettings(gs); err != nil {
		t.Fatal(err)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	missing := filepath.Join(tmp, "no-caddy-here")
	sup := caddy.NewSupervisor(missing, "http://localhost:2019", tmp, db)
	gen := caddyfile.New(db, tmp, "http://localhost:2019")
	plug := plugins.New(db, "go", "xcaddy", missing, tmp)
	h := New(db, auth.New(db, "superadmin", string(hash)), sup, caddy.NewMetricsCollector("http://localhost:2019"), gen, plug, audit.New(db))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"superadmin","password":"secret123"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	cookie := rec.Result().Cookies()[0]
	call := func(method string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/setup/caddy-build", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	waitState := func(want string) map[string]any {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			_, m := call(http.MethodGet)
			if m["state"] == want {
				return m
			}
			if time.Now().After(deadline) {
				t.Fatalf("state %v, want %s", m["state"], want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	if _, m := call(http.MethodGet); m["state"] != "idle" || m["caddy_available"] != false {
		t.Fatalf("initial status: %v", m)
	}

	// First attempt fails; the log written so far is kept.
	release := make(chan struct{})
	h.setupBuild.build = func(live io.Writer) (plugins.BuildResult, error) {
		fmt.Fprintln(live, "downloading go")
		<-release
		return plugins.BuildResult{}, errors.New("network down")
	}
	if code, m := call(http.MethodPost); code != http.StatusAccepted || m["state"] != "running" {
		t.Fatalf("start: %d %v", code, m)
	}
	// A second start while running does not start another build.
	if code, m := call(http.MethodPost); code != http.StatusOK || m["state"] != "running" {
		t.Fatalf("start while running: %d %v", code, m)
	}
	close(release)
	m := waitState("failed")
	if !bytes.Contains([]byte(m["output"].(string)), []byte("downloading go")) || m["error"] == "" {
		t.Fatalf("failed status: %v", m)
	}

	// Retry succeeds and switches to the new binary.
	bin := filepath.Join(tmp, "caddy_std_test")
	if err := os.WriteFile(bin, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.setupBuild.build = func(live io.Writer) (plugins.BuildResult, error) {
		fmt.Fprintln(live, "built")
		return plugins.BuildResult{Name: "caddy_std_test", Path: bin}, nil
	}
	if code, _ := call(http.MethodPost); code != http.StatusAccepted {
		t.Fatalf("retry: %d", code)
	}
	m = waitState("done")
	if m["activated"] != true || m["caddy_available"] != true || m["name"] != "caddy_std_test" {
		t.Fatalf("done status: %v", m)
	}
	if sup.CaddyBin() != bin {
		t.Fatalf("supervisor binary %q, want %q", sup.CaddyBin(), bin)
	}

	// With Caddy available, starting again builds nothing.
	h.setupBuild.build = func(io.Writer) (plugins.BuildResult, error) {
		t.Error("build started although Caddy is available")
		return plugins.BuildResult{}, nil
	}
	if code, m := call(http.MethodPost); code != http.StatusOK || m["state"] != "done" {
		t.Fatalf("start with Caddy available: %d %v", code, m)
	}
}
