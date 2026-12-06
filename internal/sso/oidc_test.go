package sso

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func signJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]interface{}) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCFlow(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	var srv *httptest.Server
	var nonce string
	var gotVerifier string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth",
			"token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		gotVerifier = r.PostForm.Get("code_verifier")
		u, p, _ := r.BasicAuth()
		if u != "cmddy" || p != "s3cret" || r.PostForm.Get("code") != "thecode" {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		tok := signJWT(t, key, "k1", map[string]interface{}{"iss": srv.URL, "aud": "cmddy", "sub": "u1", "nonce": nonce,
			"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "preferred_username": "alice", "groups": []string{"ops"}})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"id_token": tok, "access_token": "at", "token_type": "Bearer"})
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()
	old := httpClient
	httpClient = srv.Client()
	defer func() { httpClient = old }()

	cfg, err := Discover(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	nonce = "n0nce"
	u := AuthCodeURL(cfg, "cmddy", "https://ui/cb", "", "st", nonce, "verifier123")
	pu, _ := url.Parse(u)
	if pu.Query().Get("code_challenge_method") != "S256" || !strings.Contains(pu.Query().Get("scope"), "openid") {
		t.Fatalf("auth url %s", u)
	}
	claims, err := Exchange(cfg, "cmddy", "s3cret", "https://ui/cb", "thecode", "verifier123", nonce)
	if err != nil {
		t.Fatal(err)
	}
	if claims["preferred_username"] != "alice" || gotVerifier != "verifier123" {
		t.Fatalf("claims %v verifier %q", claims, gotVerifier)
	}
	if _, err := Exchange(cfg, "cmddy", "s3cret", "https://ui/cb", "thecode", "verifier123", "other"); err == nil {
		t.Fatal("nonce mismatch accepted")
	}

	// Tampered, wrong audience, expired and alg=none tokens are refused.
	good := signJWT(t, key, "k1", map[string]interface{}{"iss": srv.URL, "aud": "cmddy", "nonce": "x", "exp": time.Now().Add(time.Hour).Unix()})
	parts := strings.Split(good, ".")
	evil, _ := json.Marshal(map[string]interface{}{"iss": srv.URL, "aud": "cmddy", "nonce": "x", "exp": time.Now().Add(time.Hour).Unix(), "sub": "admin"})
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(evil) + "." + parts[2]
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."
	wrongAud := signJWT(t, key, "k1", map[string]interface{}{"iss": srv.URL, "aud": "other", "nonce": "x", "exp": time.Now().Add(time.Hour).Unix()})
	expired := signJWT(t, key, "k1", map[string]interface{}{"iss": srv.URL, "aud": "cmddy", "nonce": "x", "exp": time.Now().Add(-time.Hour).Unix()})
	if _, err := VerifyIDToken(cfg, "cmddy", good, "x", time.Now()); err != nil {
		t.Fatalf("good token refused: %v", err)
	}
	for name, tok := range map[string]string{"tampered": tampered, "none": none, "aud": wrongAud, "expired": expired} {
		if _, err := VerifyIDToken(cfg, "cmddy", tok, "x", time.Now()); err == nil {
			t.Errorf("%s token accepted", name)
		}
	}
}
