package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/plugins"
	"golang.org/x/crypto/bcrypt"
)

// TestSetupComplete: /api/me reports installed: false until the wizard is completed;
// completing it is refused while no Caddy is available (the first step can't be
// skipped), then records installed in the database.
func TestSetupComplete(t *testing.T) {
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	caddyBin := filepath.Join(tmp, "caddy-bin")
	sup := caddy.NewSupervisor(caddyBin, "http://localhost:2019", tmp, db)
	h := New(db, auth.New(db, "superadmin", string(hash)), sup, caddy.NewMetricsCollector("http://localhost:2019"),
		caddyfile.New(db, tmp, "http://localhost:2019"), plugins.New(db, "go", "xcaddy", caddyBin, tmp), audit.New(db))
	if err := db.SetInstalled(false); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"superadmin","password":"secret123"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	cookie := rec.Result().Cookies()[0]
	call := func(method, path string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}

	if _, m := call(http.MethodGet, "/api/me"); m["installed"] != false {
		t.Fatalf("me before setup: installed = %v", m["installed"])
	}
	if code, _ := call(http.MethodPost, "/api/setup/complete"); code != http.StatusConflict {
		t.Fatalf("complete without Caddy: %d, want 409", code)
	}
	if inst, _, _ := db.Installed(); inst {
		t.Fatal("installed before Caddy was built")
	}

	if err := os.WriteFile(caddyBin, []byte("fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, m := call(http.MethodPost, "/api/setup/complete"); code != http.StatusOK || m["installed"] != true {
		t.Fatalf("complete: %d %v", code, m)
	}
	if _, m := call(http.MethodGet, "/api/me"); m["installed"] != true {
		t.Fatalf("me after setup: installed = %v", m["installed"])
	}
	if inst, _, _ := db.Installed(); !inst {
		t.Fatal("installed not recorded")
	}
}
