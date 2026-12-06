package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bearer sends a request authenticated with an API token instead of a session.
func bearer(mux *http.ServeMux, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestAPITokenScopesEnforced(t *testing.T) {
	_, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	rec := doJSON(mux, "POST", "/api/tokens", `{"name":"ro","scopes":{"hosts":"view"}}`, admin, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token: %d %s", rec.Code, rec.Body.String())
	}
	var tok struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &tok)

	cases := []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/hosts", http.StatusOK},                  // in scope
		{"POST", "/api/hosts", http.StatusForbidden},          // view scope cannot change
		{"GET", "/api/settings", http.StatusForbidden},        // other feature
		{"GET", "/api/users", http.StatusForbidden},           // admin route
		{"GET", "/api/tokens", http.StatusForbidden},          // tokens cannot manage tokens
		{"POST", "/api/me/2fa/disable", http.StatusForbidden}, // nor the account's 2FA
		{"GET", "/api/settings/sso", http.StatusForbidden},    // nor SSO settings
	}
	for _, c := range cases {
		got := bearer(mux, c.method, c.path, tok.Token, "{}").Code
		if got != c.want && !(c.want == http.StatusForbidden && got == http.StatusUnauthorized) {
			t.Errorf("token %s %s: got %d, want %d", c.method, c.path, got, c.want)
		}
	}
	for _, bad := range []string{"", "x", tok.Token + "x", strings.ToUpper(tok.Token)} {
		if got := bearer(mux, "GET", "/api/hosts", bad, "").Code; got != http.StatusUnauthorized {
			t.Errorf("invalid token %q: got %d, want 401", bad, got)
		}
	}
	// Revoked tokens stop working at once.
	var list struct {
		Tokens []struct{ ID int64 } `json:"tokens"`
	}
	_ = json.Unmarshal(doJSON(mux, "GET", "/api/tokens", "", admin, nil).Body.Bytes(), &list)
	if len(list.Tokens) != 1 {
		t.Fatalf("token list: %+v", list)
	}
	if rec := doJSON(mux, "DELETE", "/api/tokens/"+itoa(list.Tokens[0].ID), "", admin, nil); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	if got := bearer(mux, "GET", "/api/hosts", tok.Token, "").Code; got != http.StatusUnauthorized {
		t.Errorf("revoked token: got %d, want 401", got)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestLoginLockout(t *testing.T) {
	_, mux := routeTestServer(t)
	reset := func() {
		loginThrottle.mu.Lock()
		loginThrottle.fails = map[string][]time.Time{}
		loginThrottle.mu.Unlock()
	}
	reset() // other tests' failed sign-ins share the package-level throttle
	t.Cleanup(reset)
	try := func(pw string) int {
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"viewer1","password":"`+pw+`"}`))
		req.RemoteAddr = "198.51.100.77:4000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < throttlePerUser; i++ {
		if c := try("wrong"); c != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, c)
		}
	}
	// Locked: even the right password is refused for now.
	if c := try("pw1"); c != http.StatusTooManyRequests {
		t.Fatalf("after %d failures the right password got %d, want 429", throttlePerUser, c)
	}
}

func TestSessionFixationRefused(t *testing.T) {
	_, mux := routeTestServer(t)
	req := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"viewer1","password":"pw1"}`))
	req.AddCookie(&http.Cookie{Name: "cmddy_session", Value: "attacker-chosen-session-id"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "cmddy_session" && c.Value == "attacker-chosen-session-id" {
			t.Fatal("login kept a session ID chosen by the client")
		}
	}
	fixed := &http.Cookie{Name: "cmddy_session", Value: "attacker-chosen-session-id"}
	if got := doJSON(mux, "GET", "/api/me", "", fixed, nil).Code; got != http.StatusUnauthorized {
		t.Fatalf("attacker session ID works: %d", got)
	}
}

func TestPathTraversalRefused(t *testing.T) {
	h, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	secret, _ := os.ReadFile(h.db.KeyPath())
	for _, p := range []string{
		"/api/basic-auth/files/..%2Fsecret.key",
		"/api/basic-auth/files/..%2F..%2F..%2Fetc%2Fpasswd",
		"/api/snapshots/..%2F..%2Fsecret.key",
		"/api/snapshots/..",
	} {
		rec := doJSON(mux, "GET", p, "", admin, nil)
		if rec.Code == http.StatusOK && (len(secret) > 0 && strings.Contains(rec.Body.String(), strings.TrimSpace(string(secret))) ||
			strings.Contains(rec.Body.String(), "root:")) {
			t.Errorf("GET %s leaked a file outside its folder", p)
		}
		if rec.Code >= 500 {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}
	outside := filepath.Join(filepath.Dir(h.dataDir), "pwned.basicauth")
	rec := doJSON(mux, "PUT", "/api/basic-auth/files/..%2Fpwned.basicauth", `{"content":"x:y"}`, admin, nil)
	if _, err := os.Stat(outside); err == nil {
		t.Errorf("PUT wrote outside the data folder (status %d)", rec.Code)
	}
}

func TestInjectionProbesDoNotBreakQueries(t *testing.T) {
	h, mux := routeTestServer(t)
	if err := h.SetRequestsDB(filepath.Join(t.TempDir(), "requests.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.reqlog.Close() }) // Windows can't remove an open file
	admin := login(t, mux, "superadmin", "secret123")
	probes := []string{"'", `' OR '1'='1`, "1; DROP TABLE users;--", `") UNION SELECT password_hash FROM users--`, "%00", "\\"}
	for _, base := range []string{"/api/requests?q=", "/api/requests?host=", "/api/audit?q=", "/api/audit?user=", "/api/requests/export?q="} {
		for _, p := range probes {
			rec := doJSON(mux, "GET", base+urlq(p), "", admin, nil)
			if rec.Code >= 500 {
				t.Errorf("GET %s%q: %d %s", base, p, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "$2a$") {
				t.Errorf("GET %s%q returned a password hash", base, p)
			}
		}
	}
	// The users table is intact.
	login(t, mux, "viewer1", "pw1")
}

func urlq(s string) string {
	r := strings.NewReplacer("%", "%25", " ", "%20", "'", "%27", `"`, "%22", ";", "%3B", "#", "%23", "&", "%26", "\\", "%5C", "(", "%28", ")", "%29")
	return r.Replace(s)
}

func TestOversizedBodyRefused(t *testing.T) {
	_, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	big := `{"name":"big","hostnames":"big.example","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"80","notes":"` +
		strings.Repeat("A", 6<<20) + `"}`
	if rec := doJSON(mux, "POST", "/api/hosts", big, admin, nil); rec.Code == http.StatusCreated || rec.Code >= 500 {
		t.Fatalf("6 MB body: %d", rec.Code)
	}
}

func TestSecretsHiddenFromViewers(t *testing.T) {
	_, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	rec := doJSON(mux, "PUT", "/api/tls", `{"acme_email":"ops@example.com","cert_authority":"production","dns_provider":"cloudflare","dns_credentials":"{\"api_token\":\"cf-very-secret-token\"}"}`, admin, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("save TLS: %d %s", rec.Code, rec.Body.String())
	}
	viewer := login(t, mux, "viewer1", "pw1")
	for _, ck := range []*http.Cookie{viewer, admin} {
		if body := doJSON(mux, "GET", "/api/tls", "", ck, nil).Body.String(); strings.Contains(body, "cf-very-secret-token") {
			t.Errorf("GET /api/tls returned the DNS token in clear")
		}
	}
	if body := doJSON(mux, "GET", "/api/caddyfile/export", "", viewer, nil).Body.String(); strings.Contains(body, "cf-very-secret-token") {
		t.Errorf("viewer can read the DNS token in the Caddyfile")
	}
}
