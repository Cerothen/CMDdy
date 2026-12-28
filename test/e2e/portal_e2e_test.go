//go:build e2e

package e2e

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"golang.org/x/net/publicsuffix"
)

const (
	portalPassword = "portal-visitor-pw"
	totpSecret     = "e2e-authenticator-secret"
)

// visitor is a browser: it keeps cookies by a browser's rules, follows redirects and
// reaches Caddy on 443 like someone behind a router.
type visitor struct {
	t *testing.T
	c *http.Client
}

func (e *env) visitor(t *testing.T) visitor {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	return visitor{t, &http.Client{Jar: jar, Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // Caddy's local certificates
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasSuffix(addr, ".test:443") {
				addr = fmt.Sprintf("127.0.0.1:%d", e.httpsPort)
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}}
}

// page is where a visitor ends up.
type page struct {
	url  *url.URL
	code int
	body string
}

// protected reports whether the page came from the site behind the sign-in.
func (p page) protected() bool { return strings.Contains(p.body, "backend ok") }

func (p page) String() string { return fmt.Sprintf("%d %s %.300q", p.code, p.url, p.body) }

func (v visitor) send(req *http.Request) page {
	v.t.Helper()
	resp, err := v.c.Do(req)
	if err != nil {
		v.t.Fatalf("%s: %v", req.URL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return page{resp.Request.URL, resp.StatusCode, string(b)}
}

func (v visitor) open(address string) page {
	v.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, address, nil)
	return v.send(req)
}

func (v visitor) submit(at page, form url.Values) page {
	v.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, at.url.String(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return v.send(req)
}

// signIn opens address, fills in the portal's user name and password pages and returns
// the page that follows.
func (v visitor) signIn(address, user string) page {
	v.t.Helper()
	at := v.open(address)
	if at.protected() || !strings.HasPrefix(at.url.Path, "/login") {
		v.t.Fatalf("a visitor who is not signed in got %s", at)
	}
	at = v.submit(at, url.Values{"username": {user}, "realm": {"local"}})
	if !strings.HasPrefix(at.url.Path, "/sandbox/") {
		v.t.Fatalf("the portal did not ask for a password: %s", at)
	}
	return v.submit(at, url.Values{"secret": {portalPassword}})
}

// oidcProvider is a small OpenID Connect provider that signs everyone in as one user.
func oidcProvider(t *testing.T) *httptest.Server {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	var nonces sync.Map // code -> nonce
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	answer := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token",
			"jwks_uri": srv.URL + "/keys", "userinfo_endpoint": srv.URL + "/userinfo"})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"keys": []map[string]string{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "e2e",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != "e2e-client" {
			http.Error(w, "unknown client", http.StatusBadRequest)
			return
		}
		code := rand.Text()
		nonces.Store(code, q.Get("nonce"))
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	claims := map[string]any{"sub": "oidc-1", "email": "oidc@sso.test", "name": "Oidc Visitor"}
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		nonce, ok := nonces.LoadAndDelete(r.FormValue("code"))
		id, secret, basic := r.BasicAuth()
		if !basic {
			id, secret = r.FormValue("client_id"), r.FormValue("client_secret")
		}
		if !ok || id != "e2e-client" || secret != "e2e-client-secret" {
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		c := map[string]any{"iss": srv.URL, "aud": "e2e-client", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce}
		for k, v := range claims {
			c[k] = v
		}
		head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "e2e"})
		body, _ := json.Marshal(c)
		token := b64(head) + "." + b64(body)
		sum := sha256.Sum256([]byte(token))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		answer(w, map[string]any{"access_token": "e2e-access", "token_type": "Bearer", "expires_in": 3600, "id_token": token + "." + b64(sig)})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, _ *http.Request) { answer(w, claims) })
	return srv
}

// addTOTP registers an authenticator app for a local account, as the portal's profile page does.
func (e *env) addTOTP(user string) {
	e.t.Helper()
	var list struct {
		File string `json:"file"`
	}
	e.getJSON("/api/security/users", &list)
	b, err := os.ReadFile(filepath.FromSlash(list.File))
	if err != nil {
		e.t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		e.t.Fatal(err)
	}
	for _, u := range doc["users"].([]any) {
		if m := u.(map[string]any); m["username"] == user {
			m["mfa_tokens"] = []map[string]any{{"id": "e2etotp1", "type": "totp", "algorithm": "sha1", "comment": "e2e", "secret": totpSecret,
				"period": 30, "digits": 6, "created_at": time.Now().UTC().Format(time.RFC3339)}}
		}
	}
	b, _ = json.Marshal(doc)
	if err := os.WriteFile(filepath.FromSlash(list.File), b, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// caddy-security from the visitor's side: signing in at a portal, coming back to the page
// that asked for it (issue 33), and what each policy lets through.
func TestPortalSignIn(t *testing.T) {
	e := start(t)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "backend ok path=%s user=%q email=%q roles=%q", r.URL.Path,
			r.Header.Get("X-Token-User-Name"), r.Header.Get("X-Token-User-Email"), r.Header.Get("X-Token-User-Roles"))
	}))
	t.Cleanup(site.Close)
	siteHost, sitePort, _ := net.SplitHostPort(strings.TrimPrefix(site.URL, "http://"))
	idp := oidcProvider(t)

	for _, name := range []string{"visitor", "careful"} {
		if c, b := e.do(http.MethodPost, "/api/security/users", map[string]any{"username": name, "email": name + "@sso.test",
			"password": portalPassword, "roles": []string{"authp/user"}}); c != http.StatusOK {
			t.Fatalf("create account %s: %d %s", name, c, b)
		}
	}
	e.addTOTP("careful")
	e.put("/api/security", map[string]any{
		"portals": []map[string]any{
			{"id": 0, "name": "Main", "hostname": "portal.sso.test", "local_store": true,
				"extra": "transform user {\n  match email careful@sso.test\n  require mfa\n}",
				"providers": []map[string]any{{"name": "fake", "driver": "generic", "realm": "fake", "client_id": "e2e-client", "client_secret": "e2e-client-secret",
					"base_auth_url": idp.URL, "metadata_url": idp.URL + "/.well-known/openid-configuration", "extra": "disable tls verification"}}},
			{"id": 0, "name": "Brief", "hostname": "portal.brief.test", "local_store": true, "token_lifetime_sec": 5},
		},
		"policies": []map[string]any{
			{"id": 0, "name": "Users", "portal_id": 1, "inject_headers": true, "validate_bearer": true},
			{"id": 0, "name": "Admins", "portal_id": 1, "allow_roles": "authp/admin"},
			{"id": 0, "name": "Brief", "portal_id": 2},
		},
	})
	const users, admins, brief = 1, 2, 3
	host := func(name string, extra map[string]any) int64 {
		h := map[string]any{"port_80": false, "port_443": true, "dest_host": siteHost, "dest_port": sitePort}
		for k, v := range extra {
			h[k] = v
		}
		return e.createHost(name, h)
	}
	host("sso.test", map[string]any{"security_policy_id": users})
	host("app.sso.test", map[string]any{"security_policy_id": users, "auth_bypass_paths": "/public/*"})
	host("admin.sso.test", map[string]any{"security_policy_id": admins})
	host("app.other.test", map[string]any{"security_policy_id": users}) // out of reach of the portal's cookie
	host("app.brief.test", map[string]any{"security_policy_id": brief})
	open := host("open.sso.test", nil)
	e.create(fmt.Sprintf("/api/hosts/%d/routes", open), map[string]any{"path_matcher": "/private/*", "type": "reverse_proxy", "dest_scheme": "http",
		"dest_host": siteHost, "dest_port": sitePort, "access_override": true, "access": map[string]any{"security_policy_id": users}})
	e.apply()

	const address = "https://sso.test/reports?year=2026"
	in := e.visitor(t)
	at := in.signIn(address, "visitor")
	if at.url.String() != address || !at.protected() {
		t.Fatalf("after signing in the visitor is on %s, want %s", at, address)
	}

	t.Run("user headers reach the backend", func(t *testing.T) {
		if !strings.Contains(at.body, `email="visitor@sso.test"`) || !strings.Contains(at.body, "authp/user") {
			t.Errorf("got %s", at)
		}
		req, _ := http.NewRequest(http.MethodGet, "https://sso.test/", nil)
		req.Header.Set("X-Token-User-Email", "forged@sso.test")
		if p := in.send(req); !p.protected() || strings.Contains(p.body, "forged") {
			t.Errorf("a forged user header got through: %s", p)
		}
	})
	t.Run("sign-in is shared", func(t *testing.T) {
		if p := in.open("https://app.sso.test/"); p.url.Host != "app.sso.test" || !p.protected() {
			t.Errorf("got %s", p)
		}
	})
	t.Run("another domain does not loop", func(t *testing.T) {
		if p := in.open("https://app.other.test/"); p.url.Host != "portal.sso.test" || p.protected() {
			t.Errorf("got %s", p)
		}
	})
	t.Run("missing role is refused", func(t *testing.T) {
		if p := in.open("https://admin.sso.test/"); p.code != http.StatusForbidden || p.protected() {
			t.Errorf("got %s, want 403", p)
		}
	})
	t.Run("bypass paths", func(t *testing.T) {
		v := e.visitor(t)
		if p := v.open("https://app.sso.test/public/logo.png"); p.url.Host != "app.sso.test" || !p.protected() {
			t.Errorf("bypass path got %s", p)
		}
		if p := v.open("https://app.sso.test/other"); p.protected() {
			t.Errorf("path outside the bypass got %s", p)
		}
	})
	t.Run("policy on one route", func(t *testing.T) {
		v := e.visitor(t)
		if p := v.open("https://open.sso.test/"); !p.protected() {
			t.Errorf("open part of the host got %s", p)
		}
		if p := v.signIn("https://open.sso.test/private/a", "visitor"); p.url.String() != "https://open.sso.test/private/a" || !p.protected() {
			t.Errorf("after signing in on the route the visitor is on %s", p)
		}
	})
	t.Run("bearer token", func(t *testing.T) {
		token := ""
		for _, c := range in.c.Jar.Cookies(&url.URL{Scheme: "https", Host: "sso.test"}) {
			if c.Name == "AUTHP_ACCESS_TOKEN" {
				token = c.Value
			}
		}
		if token == "" {
			t.Fatal("no access token cookie")
		}
		for value, want := range map[string]bool{token: true, token[:len(token)-8] + "AAAAAAAA": false} {
			req, _ := http.NewRequest(http.MethodGet, "https://sso.test/api", nil)
			req.Header.Set("Authorization", "Bearer "+value)
			if p := e.visitor(t).send(req); p.protected() != want {
				t.Errorf("let through = %v, want %v: %s", p.protected(), want, p)
			}
		}
	})
	t.Run("sign-out", func(t *testing.T) {
		in.open("https://portal.sso.test/logout")
		if p := in.open(address); p.protected() {
			t.Errorf("still signed in: %s", p)
		}
	})
	t.Run("session ends", func(t *testing.T) {
		v := e.visitor(t)
		if p := v.signIn("https://app.brief.test/", "visitor"); p.url.Host != "app.brief.test" || !p.protected() {
			t.Fatalf("got %s", p)
		}
		eventually(t, "session after its lifetime", "false", 30*time.Second, func() string {
			return fmt.Sprint(v.open("https://app.brief.test/").protected())
		})
	})
	t.Run("two-factor sign-in", func(t *testing.T) {
		v := e.visitor(t)
		p := v.signIn(address, "careful")
		if p.protected() || !strings.HasPrefix(p.url.Path, "/sandbox/") {
			t.Fatalf("no second factor asked: %s", p)
		}
		if x := v.open(address); x.protected() {
			t.Fatalf("let in after the password alone: %s", x)
		}
		code, err := totp.GenerateCode(base32.StdEncoding.EncodeToString([]byte(totpSecret)), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		p.url = p.url.JoinPath("mfa-app-auth")
		if p = v.submit(p, url.Values{"passcode": {code}}); p.url.String() != address || !p.protected() {
			t.Errorf("after the code the visitor is on %s", p)
		}
	})
	t.Run("OpenID Connect provider", func(t *testing.T) {
		v := e.visitor(t)
		login := v.open(address)
		m := regexp.MustCompile(`href="([^"]*oauth2/fake[^"]*)"`).FindStringSubmatch(login.body)
		if m == nil {
			t.Fatalf("no provider link on the sign-in page: %s", login.body)
		}
		link, err := login.url.Parse(html.UnescapeString(m[1]))
		if err != nil {
			t.Fatal(err)
		}
		if p := v.open(link.String()); p.url.String() != address || !strings.Contains(p.body, `email="oidc@sso.test"`) {
			t.Errorf("after signing in the visitor is on %s", p)
		}
	})
}
