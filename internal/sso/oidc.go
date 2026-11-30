// Package sso signs users in to CMDdy through OpenID Connect or SAML 2.0.
package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

// OIDCConfig is the part of the discovery document CMDdy uses.
type OIDCConfig struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type oidcCache struct {
	cfg     OIDCConfig
	keys    []jwk
	fetched time.Time
	keysAt  time.Time
}

var (
	cacheMu sync.Mutex
	caches  = map[string]*oidcCache{}
)

func getJSON(u string, v interface{}) error {
	resp, err := httpClient.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// Discover loads (and caches for an hour) the issuer's OpenID configuration.
func Discover(issuer string) (OIDCConfig, error) {
	issuer = strings.TrimRight(issuer, "/")
	cacheMu.Lock()
	c := caches[issuer]
	cacheMu.Unlock()
	if c != nil && time.Since(c.fetched) < time.Hour {
		return c.cfg, nil
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" && !(u.Scheme == "http" && isLocalHost(u.Hostname())) {
		return OIDCConfig{}, errors.New("the issuer must be an https:// URL")
	}
	var cfg OIDCConfig
	if err := getJSON(issuer+"/.well-known/openid-configuration", &cfg); err != nil {
		return cfg, fmt.Errorf("OpenID discovery: %w", err)
	}
	if strings.TrimRight(cfg.Issuer, "/") != issuer {
		return cfg, fmt.Errorf("OpenID discovery: the issuer says it is %q, not %q", cfg.Issuer, issuer)
	}
	if cfg.AuthorizationEndpoint == "" || cfg.TokenEndpoint == "" || cfg.JWKSURI == "" {
		return cfg, errors.New("OpenID discovery: the configuration lacks endpoints")
	}
	cacheMu.Lock()
	caches[issuer] = &oidcCache{cfg: cfg, fetched: time.Now()}
	cacheMu.Unlock()
	return cfg, nil
}

func isLocalHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// AuthCodeURL builds the authorization request (code flow with PKCE S256).
func AuthCodeURL(cfg OIDCConfig, clientID, redirectURI, scopes, state, nonce, verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	sc := []string{"openid"}
	for _, s := range strings.Fields(strings.ReplaceAll(scopes, ",", " ")) {
		if s != "openid" {
			sc = append(sc, s)
		}
	}
	if len(sc) == 1 {
		sc = append(sc, "profile", "email")
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {strings.Join(sc, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(cfg.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return cfg.AuthorizationEndpoint + sep + q.Encode()
}

// Exchange redeems the code and returns the verified ID token claims (merged with
// the userinfo answer when the IdP has one).
func Exchange(cfg OIDCConfig, clientID, clientSecret, redirectURI, code, verifier, nonce string) (map[string]interface{}, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"client_id":     {clientID},
	}
	req, err := http.NewRequest(http.MethodPost, cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if clientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(clientSecret))
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	var tok struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return nil, fmt.Errorf("token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || tok.IDToken == "" {
		msg := tok.Error
		if tok.ErrorDesc != "" {
			msg += ": " + tok.ErrorDesc
		}
		return nil, fmt.Errorf("token request refused (HTTP %d) %s", resp.StatusCode, msg)
	}
	claims, err := VerifyIDToken(cfg, clientID, tok.IDToken, nonce, time.Now())
	if err != nil {
		return nil, err
	}
	if cfg.UserinfoEndpoint != "" && tok.AccessToken != "" {
		if ui, err := userinfo(cfg.UserinfoEndpoint, tok.AccessToken); err == nil && ui["sub"] == claims["sub"] {
			for k, v := range ui {
				if _, ok := claims[k]; !ok {
					claims[k] = v
				}
			}
		}
	}
	return claims, nil
}

func userinfo(endpoint, accessToken string) (map[string]interface{}, error) {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo: HTTP %d", resp.StatusCode)
	}
	out := map[string]interface{}{}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	return out, err
}

func keysFor(cfg OIDCConfig, refresh bool) ([]jwk, error) {
	cacheMu.Lock()
	c := caches[strings.TrimRight(cfg.Issuer, "/")]
	if c == nil {
		c = &oidcCache{cfg: cfg, fetched: time.Now()}
		caches[strings.TrimRight(cfg.Issuer, "/")] = c
	}
	keys, at := c.keys, c.keysAt
	cacheMu.Unlock()
	// Refetch on an unknown key id, but at most once a minute.
	if keys != nil && time.Since(at) < time.Hour && (!refresh || time.Since(at) < time.Minute) {
		return keys, nil
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := getJSON(cfg.JWKSURI, &set); err != nil {
		if keys != nil {
			return keys, nil
		}
		return nil, fmt.Errorf("signing keys: %w", err)
	}
	cacheMu.Lock()
	c.keys, c.keysAt = set.Keys, time.Now()
	cacheMu.Unlock()
	return set.Keys, nil
}

// VerifyIDToken checks an ID token's signature (RS*, PS*, ES*, EdDSA from the
// issuer's keys), issuer, audience, expiry and nonce, and returns its claims.
func VerifyIDToken(cfg OIDCConfig, clientID, raw, nonce string, now time.Time) (map[string]interface{}, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("ID token: not a JWT")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &hdr) != nil {
		return nil, errors.New("ID token: bad header")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("ID token: bad signature encoding")
	}
	signed := []byte(parts[0] + "." + parts[1])
	verified := false
	for attempt := 0; attempt < 2 && !verified; attempt++ {
		keys, err := keysFor(cfg, attempt == 1)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if hdr.Kid != "" && k.Kid != "" && k.Kid != hdr.Kid {
				continue
			}
			if k.Use != "" && k.Use != "sig" {
				continue
			}
			if k.Alg != "" && k.Alg != hdr.Alg {
				continue
			}
			if verifyJWS(hdr.Alg, k, signed, sig) == nil {
				verified = true
				break
			}
		}
	}
	if !verified {
		return nil, fmt.Errorf("ID token: signature not valid for any of the issuer's keys (alg %s)", hdr.Alg)
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("ID token: bad payload")
	}
	claims := map[string]interface{}{}
	dec := json.NewDecoder(strings.NewReader(string(pb)))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		return nil, errors.New("ID token: bad payload")
	}
	if iss, _ := claims["iss"].(string); strings.TrimRight(iss, "/") != strings.TrimRight(cfg.Issuer, "/") {
		return nil, fmt.Errorf("ID token: issued by %q", iss)
	}
	if !audienceHas(claims["aud"], clientID) {
		return nil, errors.New("ID token: not issued for this client")
	}
	if azp, ok := claims["azp"].(string); ok && azp != "" && azp != clientID {
		return nil, errors.New("ID token: authorized party is another client")
	}
	exp, ok := numClaim(claims["exp"])
	if !ok || now.After(time.Unix(exp, 0).Add(time.Minute)) {
		return nil, errors.New("ID token: expired")
	}
	if iat, ok := numClaim(claims["iat"]); ok && time.Unix(iat, 0).After(now.Add(5*time.Minute)) {
		return nil, errors.New("ID token: issued in the future")
	}
	if n, _ := claims["nonce"].(string); subtle.ConstantTimeCompare([]byte(n), []byte(nonce)) != 1 || nonce == "" {
		return nil, errors.New("ID token: nonce mismatch")
	}
	return claims, nil
}

func numClaim(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(n), true
	}
	return 0, false
}

func audienceHas(aud interface{}, clientID string) bool {
	switch a := aud.(type) {
	case string:
		return a == clientID
	case []interface{}:
		for _, x := range a {
			if s, _ := x.(string); s == clientID {
				return true
			}
		}
	}
	return false
}

func b64int(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func verifyJWS(alg string, k jwk, signed, sig []byte) error {
	if len(alg) != 5 && alg != "EdDSA" {
		return fmt.Errorf("unsupported algorithm %q", alg)
	}
	var hf func() hash.Hash
	var ch crypto.Hash
	switch alg[len(alg)-3:] {
	case "256":
		hf, ch = sha256.New, crypto.SHA256
	case "384":
		hf, ch = sha512.New384, crypto.SHA384
	case "512":
		hf, ch = sha512.New, crypto.SHA512
	}
	switch {
	case (strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")) && k.Kty == "RSA" && hf != nil:
		n, err := b64int(k.N)
		if err != nil {
			return err
		}
		e, err := b64int(k.E)
		if err != nil || !e.IsInt64() {
			return errors.New("bad exponent")
		}
		pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
		if pub.N.BitLen() < 2048 {
			return errors.New("RSA key too small")
		}
		h := hf()
		h.Write(signed)
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(pub, ch, h.Sum(nil), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		return rsa.VerifyPKCS1v15(pub, ch, h.Sum(nil), sig)
	case strings.HasPrefix(alg, "ES") && k.Kty == "EC" && hf != nil:
		var curve elliptic.Curve
		switch alg {
		case "ES256":
			curve = elliptic.P256()
		case "ES384":
			curve = elliptic.P384()
		case "ES512":
			curve = elliptic.P521()
		}
		if curve == nil || k.Crv != curve.Params().Name {
			return errors.New("curve mismatch")
		}
		x, err1 := b64int(k.X)
		y, err2 := b64int(k.Y)
		if err1 != nil || err2 != nil {
			return errors.New("bad EC key")
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
		size := (curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return errors.New("bad EC signature size")
		}
		h := hf()
		h.Write(signed)
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(pub, h.Sum(nil), r, s) {
			return errors.New("bad signature")
		}
		return nil
	case alg == "EdDSA" && k.Kty == "OKP" && k.Crv == "Ed25519":
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return errors.New("bad Ed25519 key")
		}
		if !ed25519.Verify(ed25519.PublicKey(x), signed, sig) {
			return errors.New("bad signature")
		}
		return nil
	}
	return fmt.Errorf("unsupported algorithm %s", alg)
}
