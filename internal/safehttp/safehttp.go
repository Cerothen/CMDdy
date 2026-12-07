// Package safehttp provides the HTTP client CMDdy uses for downloads that it runs or
// trusts (Caddy, the Go toolchain, updates, GeoIP databases).
package safehttp

import (
	"errors"
	"net/http"
	"time"
)

// ErrDowngrade is returned when an HTTPS download is redirected to a plain-HTTP address,
// where anyone on the network path could replace the file.
var ErrDowngrade = errors.New("refused a redirect from HTTPS to an address that isn't HTTPS")

// CheckRedirect follows at most 10 redirects and never from HTTPS to anything else.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return ErrDowngrade
	}
	return nil
}

// Client returns a client with the given overall timeout that refuses HTTPS downgrades.
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: CheckRedirect}
}
