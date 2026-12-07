package middleware

import (
	"net/http/httptest"
	"testing"
)

func TestCrossSite(t *testing.T) {
	cases := []struct {
		method, fetch, origin, host string
		want                        bool
	}{
		{"GET", "cross-site", "", "cc.local", false},
		{"POST", "cross-site", "", "cc.local", true},
		{"POST", "same-site", "", "cc.local", true},
		{"POST", "same-origin", "https://evil.example", "cc.local", false},
		{"POST", "", "", "cc.local", false},
		{"POST", "", "http://cc.local:8443", "cc.local:8443", false},
		{"POST", "", "http://evil.example", "cc.local:8443", true},
		{"POST", "", "null", "cc.local", true},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "http://"+c.host+"/api/x", nil)
		r.Host = c.host
		if c.fetch != "" {
			r.Header.Set("Sec-Fetch-Site", c.fetch)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if got := CrossSite(r); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

// Security: API tokens (even admin-scoped ones) can't change anyone's sign-in factors.
func TestTokenForbiddenPathCoversUserTwoFactor(t *testing.T) {
	for p, want := range map[string]bool{
		"/api/users/7/2fa": true, "/api/users/2fa": true, "/api/me/2fa/disable": true, "/api/tokens": true,
		"/api/users/7": false, "/api/users": false, "/api/me": false, "/api/hosts": false,
	} {
		r := httptest.NewRequest("DELETE", p, nil)
		if got := TokenForbiddenPath(r); got != want {
			t.Errorf("%s: got %v, want %v", p, got, want)
		}
	}
}
