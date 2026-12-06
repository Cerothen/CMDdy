// Package sso signs users in to CMDdy through OpenID Connect or SAML 2.0.
//
// OIDC uses github.com/coreos/go-oidc (discovery, JWKS caching, ID token signature
// and claim checks) and golang.org/x/oauth2 (code exchange with PKCE). SAML uses
// github.com/crewjam/saml. CMDdy adds only the glue: state, nonce and browser binding.
package sso

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

// OIDCConfig is a discovered OpenID provider.
type OIDCConfig struct {
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	UserinfoEndpoint      string

	provider *oidc.Provider
}

type cachedProvider struct {
	cfg     OIDCConfig
	fetched time.Time
}

var (
	cacheMu sync.Mutex
	caches  = map[string]*cachedProvider{}
)

func clientCtx() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	return oidc.ClientContext(ctx, httpClient), cancel
}

func isLocalHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// Discover loads (and caches for an hour) the issuer's OpenID configuration. The
// issuer must be https:// (plain http is allowed only for localhost testing).
func Discover(issuer string) (OIDCConfig, error) {
	issuer = strings.TrimRight(issuer, "/")
	cacheMu.Lock()
	c := caches[issuer]
	cacheMu.Unlock()
	if c != nil && time.Since(c.fetched) < time.Hour {
		return c.cfg, nil
	}
	u, err := url.Parse(issuer)
	if err != nil || (u.Scheme != "https" && (u.Scheme != "http" || !isLocalHost(u.Hostname()))) {
		return OIDCConfig{}, errors.New("the issuer must be an https:// URL")
	}
	ctx, cancel := clientCtx()
	defer cancel()
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return OIDCConfig{}, fmt.Errorf("OpenID discovery: %w", err)
	}
	var extra struct {
		Userinfo string `json:"userinfo_endpoint"`
	}
	_ = p.Claims(&extra)
	ep := p.Endpoint()
	if ep.AuthURL == "" || ep.TokenURL == "" {
		return OIDCConfig{}, errors.New("OpenID discovery: the configuration lacks endpoints")
	}
	cfg := OIDCConfig{Issuer: issuer, AuthorizationEndpoint: ep.AuthURL, TokenEndpoint: ep.TokenURL,
		UserinfoEndpoint: extra.Userinfo, provider: p}
	cacheMu.Lock()
	caches[issuer] = &cachedProvider{cfg: cfg, fetched: time.Now()}
	cacheMu.Unlock()
	return cfg, nil
}

func oauthConfig(cfg OIDCConfig, clientID, clientSecret, redirectURI, scopes string) *oauth2.Config {
	sc := []string{oidc.ScopeOpenID}
	for _, s := range strings.Fields(strings.ReplaceAll(scopes, ",", " ")) {
		if s != oidc.ScopeOpenID {
			sc = append(sc, s)
		}
	}
	if len(sc) == 1 {
		sc = append(sc, "profile", "email")
	}
	ep := oauth2.Endpoint{AuthURL: cfg.AuthorizationEndpoint, TokenURL: cfg.TokenEndpoint}
	if clientSecret != "" {
		ep.AuthStyle = oauth2.AuthStyleInHeader
	} else {
		ep.AuthStyle = oauth2.AuthStyleInParams
	}
	return &oauth2.Config{ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURI, Endpoint: ep, Scopes: sc}
}

// AuthCodeURL builds the authorization request (code flow with PKCE S256).
func AuthCodeURL(cfg OIDCConfig, clientID, redirectURI, scopes, state, nonce, verifier string) string {
	return oauthConfig(cfg, clientID, "", redirectURI, scopes).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
}

// Exchange redeems the code and returns the verified ID token claims (merged with
// the userinfo answer when the IdP has one and it is for the same subject).
func Exchange(cfg OIDCConfig, clientID, clientSecret, redirectURI, code, verifier, nonce string) (map[string]interface{}, error) {
	if cfg.provider == nil {
		return nil, errors.New("OpenID provider not discovered")
	}
	ctx, cancel := clientCtx()
	defer cancel()
	oc := oauthConfig(cfg, clientID, clientSecret, redirectURI, "")
	tok, err := oc.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, errors.New("token response has no ID token")
	}
	claims, err := verify(ctx, cfg, clientID, raw, nonce, time.Now)
	if err != nil {
		return nil, err
	}
	if cfg.UserinfoEndpoint != "" && tok.AccessToken != "" {
		if ui, err := cfg.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == claims["sub"] {
			extra := map[string]interface{}{}
			if ui.Claims(&extra) == nil {
				for k, v := range extra {
					if _, ok := claims[k]; !ok {
						claims[k] = v
					}
				}
			}
		}
	}
	return claims, nil
}

// VerifyIDToken checks an ID token's signature against the issuer's keys, and its
// issuer, audience, authorized party, expiry and nonce, and returns its claims.
func VerifyIDToken(cfg OIDCConfig, clientID, raw, nonce string, now time.Time) (map[string]interface{}, error) {
	if cfg.provider == nil {
		return nil, errors.New("OpenID provider not discovered")
	}
	ctx, cancel := clientCtx()
	defer cancel()
	return verify(ctx, cfg, clientID, raw, nonce, func() time.Time { return now })
}

func verify(ctx context.Context, cfg OIDCConfig, clientID, raw, nonce string, now func() time.Time) (map[string]interface{}, error) {
	v := cfg.provider.Verifier(&oidc.Config{ClientID: clientID, Now: now})
	idt, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("ID token: %w", err)
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nonce)) != 1 {
		return nil, errors.New("ID token: nonce mismatch")
	}
	claims := map[string]interface{}{}
	if err := idt.Claims(&claims); err != nil {
		return nil, errors.New("ID token: bad payload")
	}
	if azp, ok := claims["azp"].(string); ok && azp != "" && azp != clientID {
		return nil, errors.New("ID token: authorized party is another client")
	}
	return claims, nil
}
