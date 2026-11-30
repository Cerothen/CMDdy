package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestAuthAndHostsAPI(t *testing.T) {
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	authSvc := auth.New(db, "superadmin", string(hash))
	sup := caddy.NewSupervisor("caddy", "http://localhost:2019", tmp, db)
	met := caddy.NewMetricsCollector("http://localhost:2019")
	gen := caddyfile.New(db, tmp, "http://localhost:2019")
	plug := plugins.New(db, "go", "xcaddy", "caddy", tmp)
	aud := audit.New(db)

	h := New(db, authSvc, sup, met, gen, plug, aud)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// Unauthenticated /api/me -> 401
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	// Login as YAML superuser
	body := bytes.NewBufferString(`{"username":"superadmin","password":"secret123"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/login", body)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}
	sessCookie := cookies[0]

	// Create a viewer user via admin API
	userBody := bytes.NewBufferString(`{"username":"viewer1","password":"pw1","role":"viewer"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/users", userBody)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create user, got %d: %s", rec.Code, rec.Body.String())
	}

	// Create a host as superadmin
	hostBody := bytes.NewBufferString(`{"name":"Example","hostnames":"example.com","type":"reverse_proxy","enabled":true,"port_80":true,"port_443":true,"dest_scheme":"http","dest_host":"127.0.0.1","dest_port":"8080"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/hosts", hostBody)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create host, got %d: %s", rec.Code, rec.Body.String())
	}
	var created map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created["name"] != "Example" {
		t.Fatalf("unexpected created host: %+v", created)
	}

	// Verify viewer cannot create hosts (403)
	req = httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"viewer1","password":"pw1"}`))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer login failed: %d", rec.Code)
	}
	viewerCookie := rec.Result().Cookies()[0]

	req = httptest.NewRequest(http.MethodPost, "/api/hosts", bytes.NewBufferString(`{"name":"Blocked"}`))
	req.AddCookie(viewerCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating host, got %d", rec.Code)
	}
}
