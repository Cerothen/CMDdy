package handlers

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/plugins"
	"golang.org/x/crypto/bcrypt"
)

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

func routeTestServer(t *testing.T) (*Handler, *http.ServeMux) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	a := auth.New(db, "superadmin", string(hash))
	h := New(db, a, caddy.NewSupervisor("caddy", "http://127.0.0.1:1", tmp, db),
		caddy.NewMetricsCollector("http://127.0.0.1:1"), caddyfile.New(db, tmp, "http://127.0.0.1:1"),
		plugins.New(db, "go", "xcaddy", "caddy", tmp), audit.New(db))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	if _, err := db.CreateUser("viewer1", mustHash(t, "pw1"), "viewer"); err != nil {
		t.Fatal(err)
	}
	return h, mux
}

func mustHash(t *testing.T, pw string) string {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func login(t *testing.T, mux *http.ServeMux, user, pw string) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login",
		bytes.NewBufferString(`{"username":"`+user+`","password":"`+pw+`"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "cmddy_session" {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func routeRequest(method, path string, ck *http.Cookie) *http.Request {
	p := pathParam.ReplaceAllString(path, "1")
	req := httptest.NewRequest(method, p, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	if ck != nil {
		req.AddCookie(ck)
	}
	return req
}

// Every registered API route that is not explicitly public must refuse a request
// without a session. New routes are covered automatically.
func TestEveryRouteRequiresAuth(t *testing.T) {
	h, mux := routeTestServer(t)
	if len(h.routes) < 50 {
		t.Fatalf("only %d routes recorded; is the route recorder still used?", len(h.routes))
	}
	for _, r := range h.routes {
		if r.Public {
			continue
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, routeRequest(r.Method, r.Path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a session: got %d, want 401", r.Method, r.Path, rec.Code)
		}
	}
}

// The public routes are a short, reviewed list. Adding one must be deliberate.
func TestPublicRoutesAreKnown(t *testing.T) {
	h, _ := routeTestServer(t)
	allowed := map[string]bool{
		"POST /api/login":                 true,
		"POST /api/logout":                true,
		"GET /api/openapi.json":           true,
		"POST /api/passkeys/login/begin":  true,
		"POST /api/passkeys/login/finish": true,
		"GET /api/sso/providers":          true,
		"GET /api/sso/{id}/start":         true,
		"GET /api/sso/{id}/callback":      true,
		"POST /api/sso/{id}/acs":          true,
		"GET /api/sso/{id}/metadata":      true,
		// These take the key of OPNsense's own pages instead of a session (TestOPNsenseLocalDNS).
		"GET /api/opnsense/localdns":  true,
		"POST /api/opnsense/localdns": true,
	}
	for _, r := range h.routes {
		if r.Public && !allowed[r.Method+" "+r.Path] {
			t.Errorf("unreviewed public route %s %s", r.Method, r.Path)
		}
	}
}

// A viewer (read-only role, no groups) must be refused on every admin route and on
// every route that changes state, except the user's own account routes.
func TestViewerCannotChangeAnything(t *testing.T) {
	h, mux := routeTestServer(t)
	ck := login(t, mux, "viewer1", "pw1")
	ownAccount := regexp.MustCompile(`^/api/(logout|me/|tokens)`)
	// Read-only probes a viewer may run on hosts they can see (checked per host).
	viewProbes := map[string]bool{
		"POST /api/hosts/{id}/test-request": true,
		"POST /api/test-request":            true,
		"POST /api/hosts/{id}/health/check": true,
	}
	for _, r := range h.routes {
		if r.Public || ownAccount.MatchString(r.Path) || viewProbes[r.Method+" "+r.Path] {
			continue
		}
		if !r.Admin && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			continue
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, routeRequest(r.Method, r.Path, ck))
		if rec.Code != http.StatusForbidden {
			t.Errorf("viewer %s %s: got %d, want 403 (%s)", r.Method, r.Path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
}
