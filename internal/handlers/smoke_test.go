package handlers

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// Every GET route answers an admin without a server error or panic, on an empty
// database and for ids that don't exist. New routes are covered automatically.
func TestAdminGetEveryRoute(t *testing.T) {
	h, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	skip := map[string]bool{
		"GET /api/caddy/logs/stream": true, // streams until the client leaves
		"GET /api/stats/live":        true,
		"GET /api/updates/releases":  true, // network: GitHub may rate-limit CI (403)
	}
	for _, r := range h.routes {
		if r.Method != http.MethodGet || skip[r.Method+" "+r.Path] {
			continue
		}
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("GET %s panicked: %v", r.Path, p)
				}
			}()
			mux.ServeHTTP(rec, routeRequest(r.Method, r.Path, ck))
		}()
		if rec.Code >= 500 && rec.Code != http.StatusServiceUnavailable { // 503: optional store not open
			t.Errorf("GET %s: %d %s", r.Path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
}

// Routes that start a Caddy build or toolchain download in the background.
var startsBuild = regexp.MustCompile(`build|toolchain|/plugins/(ensure|clean)`)

// Every write route answers an admin sending an empty or malformed body with a client
// error, never a panic or server error.
func TestAdminMalformedWrites(t *testing.T) {
	h, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	skip := map[string]bool{
		"POST /api/logout":                  true,
		"POST /api/caddy/start":             true, // starts processes
		"POST /api/caddy/stop":              true,
		"POST /api/caddy/reload":            true,
		"POST /api/updates/install":         true,
		"POST /api/updates/check":           true, // network
		"POST /api/geoip/download":          true,
		"POST /api/caddy/binaries/download": true, // network
	}
	for _, r := range h.routes {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || skip[r.Method+" "+r.Path] ||
			startsBuild.MatchString(r.Path) {
			continue
		}
		for _, body := range []string{"", "{", `{"id":"x","name":123,"hostnames":["a"]}`, "[]", "null"} {
			req := routeRequest(r.Method, r.Path, ck)
			req.Body = httptestBody(body)
			rec := httptest.NewRecorder()
			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Errorf("%s %s body %q panicked: %v", r.Method, r.Path, body, p)
					}
				}()
				mux.ServeHTTP(rec, req)
			}()
			if rec.Code >= 500 && rec.Code != http.StatusServiceUnavailable {
				t.Errorf("%s %s body %q: %d %s", r.Method, r.Path, body, rec.Code, strings.TrimSpace(rec.Body.String()))
			}
		}
	}
}

func httptestBody(s string) *readCloser { return &readCloser{strings.NewReader(s)} }

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }
