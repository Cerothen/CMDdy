package caddy

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// AdminSocket returns the Unix socket path of an admin API address written as
// "unix//path" (Caddy's form) or "unix:/path", or "" for an HTTP address.
func AdminSocket(api string) string {
	var p string
	switch {
	case strings.HasPrefix(api, "unix/"):
		p = strings.TrimPrefix(api, "unix/") // unix//path, or unix/C:/path on Windows
	case strings.HasPrefix(api, "unix:"):
		p = strings.TrimPrefix(api, "unix:")
	default:
		return ""
	}
	return filepath.FromSlash(p)
}

// AdminBase is the base URL requests to the admin API use.
func AdminBase(api string) string {
	if AdminSocket(api) != "" {
		return "http://caddy-admin"
	}
	return strings.TrimRight(api, "/")
}

// adminHTTP is shared by every client of an HTTP admin API. Caddy's /metrics compresses its
// answer when asked to, which only costs CPU on a local connection.
var adminHTTP = func() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableCompression = true
	return tr
}()

// AdminClient returns an HTTP client for the admin API (it dials the Unix socket when
// the API is one, so only processes that can open the socket reach Caddy's admin API).
func AdminClient(api string, timeout time.Duration) *http.Client {
	sock := AdminSocket(api)
	if sock == "" {
		return &http.Client{Timeout: timeout, Transport: adminHTTP}
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		MaxIdleConns:       4,
		IdleConnTimeout:    30 * time.Second,
		DisableCompression: true,
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}
