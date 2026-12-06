package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func doJSON(mux *http.ServeMux, method, path, body string, ck *http.Cookie, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if ck != nil {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestLoginSessionLifecycle(t *testing.T) {
	_, mux := routeTestServer(t)

	if rec := doJSON(mux, "POST", "/api/login", `{"username":"viewer1","password":"wrong"}`, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if rec := doJSON(mux, "POST", "/api/login", `{"username":"nobody-here","password":"pw1"}`, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user: %d", rec.Code)
	}

	ck := login(t, mux, "viewer1", "pw1")
	if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie flags: HttpOnly=%v SameSite=%v", ck.HttpOnly, ck.SameSite)
	}
	if rec := doJSON(mux, "GET", "/api/me", "", ck, nil); rec.Code != http.StatusOK {
		t.Fatalf("/api/me with session: %d", rec.Code)
	}
	// A forged or truncated session ID is refused.
	forged := *ck
	forged.Value = ck.Value[:len(ck.Value)-1] + "x"
	if rec := doJSON(mux, "GET", "/api/me", "", &forged, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("forged session: %d", rec.Code)
	}

	// Logout ends the session server-side, not just in the browser.
	rec := doJSON(mux, "POST", "/api/logout", "", ck, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout: %d", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "cmddy_session" && (c.MaxAge >= 0 || c.SameSite != http.SameSiteStrictMode) {
			t.Errorf("logout cookie: MaxAge=%d SameSite=%v", c.MaxAge, c.SameSite)
		}
	}
	if rec := doJSON(mux, "GET", "/api/me", "", ck, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("session still valid after logout: %d", rec.Code)
	}
}

func TestCrossSiteRequestsRefused(t *testing.T) {
	_, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	evil := map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}

	// A state-changing request another site makes the browser send is refused even
	// though the session cookie is valid.
	if rec := doJSON(mux, "POST", "/api/users", `{"username":"x","password":"longpassword1","role":"admin"}`, ck, evil); rec.Code != http.StatusForbidden {
		t.Errorf("cross-site POST /api/users: %d", rec.Code)
	}
	if rec := doJSON(mux, "POST", "/api/login", `{"username":"superadmin","password":"secret123"}`, nil, evil); rec.Code != http.StatusForbidden {
		t.Errorf("cross-site login: %d", rec.Code)
	}
	// The same request from the UI itself goes through.
	same := map[string]string{"Sec-Fetch-Site": "same-origin"}
	if rec := doJSON(mux, "POST", "/api/users", `{"username":"x2","password":"longpassword1","role":"viewer"}`, ck, same); rec.Code != http.StatusCreated {
		t.Errorf("same-origin POST /api/users: %d %s", rec.Code, rec.Body.String())
	}
}

func TestTwoFactorLogin(t *testing.T) {
	_, mux := routeTestServer(t)
	ck := login(t, mux, "viewer1", "pw1")

	rec := doJSON(mux, "POST", "/api/me/2fa/setup", "{}", ck, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body.String())
	}
	var setup struct{ Secret string }
	_ = json.Unmarshal(rec.Body.Bytes(), &setup)
	code, err := totpCode(setup.Secret, time.Now().Unix()/totpPeriod)
	if err != nil {
		t.Fatal(err)
	}
	if rec := doJSON(mux, "POST", "/api/me/2fa/enable", `{"code":"000000"}`, ck, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("enable with a wrong code: %d", rec.Code)
	}
	rec = doJSON(mux, "POST", "/api/me/2fa/enable", `{"code":"`+code+`"}`, ck, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
	}
	var enabled struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &enabled)
	if len(enabled.RecoveryCodes) == 0 {
		t.Fatal("no recovery codes")
	}

	// Password alone is no longer enough, and no session cookie is handed out.
	rec = doJSON(mux, "POST", "/api/login", `{"username":"viewer1","password":"pw1"}`, nil, nil)
	if rec.Code != http.StatusUnauthorized || !bytes.Contains(rec.Body.Bytes(), []byte("totp_required")) {
		t.Fatalf("login without code: %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "cmddy_session" && c.Value != "" {
			t.Fatal("session cookie issued before the second factor")
		}
	}
	// The code used to enable 2FA can't be replayed.
	if rec := doJSON(mux, "POST", "/api/login", `{"username":"viewer1","password":"pw1","code":"`+code+`"}`, nil, nil); rec.Code == http.StatusOK {
		t.Fatal("replayed TOTP code accepted")
	}
	// A recovery code works once.
	body := `{"username":"viewer1","password":"pw1","code":"` + enabled.RecoveryCodes[0] + `"}`
	if rec := doJSON(mux, "POST", "/api/login", body, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("recovery code login: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(mux, "POST", "/api/login", body, nil, nil); rec.Code == http.StatusOK {
		t.Fatal("recovery code accepted twice")
	}
}

func TestUserThemeIsPerUser(t *testing.T) {
	_, mux := routeTestServer(t)
	ck := login(t, mux, "viewer1", "pw1")
	if rec := doJSON(mux, "PUT", "/api/me/theme", `{"theme":"amoled"}`, ck, nil); rec.Code != http.StatusOK {
		t.Fatalf("save theme: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(mux, "PUT", "/api/me/theme", `{"theme":"<script>"}`, ck, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("bad theme accepted: %d", rec.Code)
	}
	var me struct {
		Theme string `json:"theme"`
	}
	rec := doJSON(mux, "GET", "/api/me", "", ck, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || me.Theme != "amoled" {
		t.Errorf("viewer1 theme = %q (%v)", me.Theme, err)
	}
	admin := login(t, mux, "superadmin", "secret123")
	rec = doJSON(mux, "GET", "/api/me", "", admin, nil)
	me.Theme = "x"
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || me.Theme != "" {
		t.Errorf("another user's theme = %q (%v)", me.Theme, err)
	}
	if rec := doJSON(mux, "PUT", "/api/me/theme", `{"theme":"amoled"}`, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous save: %d", rec.Code)
	}
}
