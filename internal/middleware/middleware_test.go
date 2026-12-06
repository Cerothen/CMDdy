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
