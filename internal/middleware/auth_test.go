package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func newAuth(t *testing.T) (*auth.AuthService, *database.DB) {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return auth.New(db, "root", ""), db
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if GetUserFromContext(r) == nil {
		w.WriteHeader(500)
		return
	}
	w.WriteHeader(204)
})

// Security: every way past AuthRequired other than a valid session or token is refused.
func TestAuthRequired(t *testing.T) {
	a, db := newAuth(t)
	if _, err := db.CreateUser("ed", "x", "editor"); err != nil {
		t.Fatal(err)
	}
	sess, err := a.NewSession(1, "ed", "editor")
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := a.NewAPIToken("ed", "ci", map[string]string{"hosts": "edit"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := AuthRequired(a)(okHandler)
	cases := []struct {
		name, method, path, cookie, authz, fetch string
		want                                     int
	}{
		{"no credentials", "GET", "/api/hosts", "", "", "", 401},
		{"bad cookie", "GET", "/api/hosts", "nope", "", "", 401},
		{"session", "GET", "/api/hosts", sess.ID, "", "", 204},
		{"cross-site POST", "POST", "/api/hosts", sess.ID, "", "cross-site", 403},
		{"same-site POST", "POST", "/api/hosts", sess.ID, "", "same-site", 403},
		{"same-origin POST", "POST", "/api/hosts", sess.ID, "", "same-origin", 204},
		{"basic auth", "GET", "/api/hosts", "", "Basic cm9vdDpyb290", "", 401},
		{"empty bearer", "GET", "/api/hosts", "", "Bearer ", "", 401},
		{"bad token", "GET", "/api/hosts", "", "Bearer cmddy_nope", "", 401},
		{"token", "GET", "/api/hosts", "", "bearer " + secret, "", 204},
		{"token cross-site still ok (no cookie)", "POST", "/api/hosts", "", "Bearer " + secret, "cross-site", 204},
		{"token on tokens", "GET", "/api/tokens", "", "Bearer " + secret, "", 403},
		{"token on 2fa", "POST", "/api/users/2fa/disable", "", "Bearer " + secret, "", 403},
		{"token on me/password", "POST", "/api/me/password", "", "Bearer " + secret, "", 403},
		{"token on logout", "POST", "/api/logout", "", "Bearer " + secret, "", 403},
		{"token on sso settings", "PUT", "/api/settings/sso", "", "Bearer " + secret, "", 403},
		{"token on me", "GET", "/api/me", "", "Bearer " + secret, "", 204},
		{"bad token beats good cookie", "GET", "/api/hosts", sess.ID, "Bearer bad", "", 401},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, nil)
		if c.cookie != "" {
			r.AddCookie(&http.Cookie{Name: "cmddy_session", Value: c.cookie})
		}
		if c.authz != "" {
			r.Header.Set("Authorization", c.authz)
		}
		if c.fetch != "" {
			r.Header.Set("Sec-Fetch-Site", c.fetch)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d (%s)", c.name, w.Code, c.want, w.Body.String())
		}
	}
	// A logged-out session no longer works.
	if err := a.Logout(sess.ID); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/hosts", nil)
	r.AddCookie(&http.Cookie{Name: "cmddy_session", Value: sess.ID})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Errorf("logged-out session: %d", w.Code)
	}
}

func TestRoleMiddleware(t *testing.T) {
	with := func(s *models.Session) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		if s == nil {
			return r
		}
		return r.WithContext(contextWith(r, s))
	}
	cases := []struct {
		name  string
		mw    func(http.Handler) http.Handler
		sess  *models.Session
		allow bool
	}{
		{"admin/none", AdminRequired, nil, false},
		{"admin/viewer", AdminRequired, &models.Session{Role: "viewer"}, false},
		{"admin/editor", AdminRequired, &models.Session{Role: "editor"}, false},
		{"admin/admin", AdminRequired, &models.Session{Role: "admin"}, true},
		{"admin/token no scope", AdminRequired, &models.Session{Role: "admin", TokenID: 3}, false},
		{"admin/token admin", AdminRequired, &models.Session{Role: "admin", TokenID: 3, TokenAdmin: true}, true},
		{"editor/none", EditorRequired, nil, false},
		{"editor/viewer", EditorRequired, &models.Session{Role: "viewer"}, false},
		{"editor/editor", EditorRequired, &models.Session{Role: "editor"}, true},
		{"editor/admin", EditorRequired, &models.Session{Role: "admin"}, true},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		c.mw(okHandler).ServeHTTP(w, with(c.sess))
		if got := w.Code == 204; got != c.allow {
			t.Errorf("%s: code %d", c.name, w.Code)
		}
	}
}

// Security: the client address is the TCP peer; forwarding headers can't spoof it.
func TestClientIPIgnoresHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	r.Header.Set("X-Real-IP", "127.0.0.1")
	if got := ClientIP(r); got != "203.0.113.9" {
		t.Errorf("ClientIP = %q", got)
	}
	r.RemoteAddr = "noport"
	if got := ClientIP(r); got != "noport" {
		t.Errorf("ClientIP without port = %q", got)
	}
}

func TestErrorResponse(t *testing.T) {
	w := httptest.NewRecorder()
	ErrorResponse(w, 418, `<script>"x"</script>`)
	if w.Code != 418 || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("code %d type %q", w.Code, w.Header().Get("Content-Type"))
	}
	if b := w.Body.String(); b == "" || b[0] != '{' {
		t.Fatalf("body %q", b)
	}
}

func contextWith(r *http.Request, s *models.Session) context.Context {
	return context.WithValue(r.Context(), sessionContextKey, s)
}
