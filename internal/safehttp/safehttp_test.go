package safehttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Security: a download that starts on HTTPS can't be redirected to plain HTTP.
func TestClientRefusesHTTPSDowngrade(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("evil")) }))
	defer plain.Close()
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		if r.URL.Path == "/https" {
			http.Redirect(w, r, "/same", http.StatusFound)
			return
		}
		http.Redirect(w, r, plain.URL+"/file", http.StatusFound)
	}))
	defer tls.Close()
	c := Client(5 * time.Second)
	c.Transport = tls.Client().Transport
	if _, err := c.Get(tls.URL + "/down"); err == nil || !errors.Is(err, ErrDowngrade) {
		t.Fatalf("downgrade followed: %v", err)
	}
	resp, err := c.Get(tls.URL + "/https")
	if err != nil {
		t.Fatalf("https redirect refused: %v", err)
	}
	resp.Body.Close()
	if _, err := c.Get(plain.URL + "/x"); err != nil && !strings.Contains(err.Error(), "evil") {
		t.Fatalf("plain http (configured by the admin) refused: %v", err)
	}
}
