// Package ondemand is CMDdy's "ask" endpoint for Caddy's on-demand TLS. Caddy asks it
// before it obtains a certificate during a TLS handshake. A name is approved when a host
// that uses on-demand TLS serves it, and new names are limited to the global burst per
// interval (Caddy itself no longer rate-limits on-demand issuance).
package ondemand

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// AskPath is the endpoint path Caddy calls with ?domain=<name>.
const AskPath = "/ask"

// maxKnown caps how many approved names are remembered.
const maxKnown = 10000

// Gate decides whether Caddy may obtain a certificate for a name.
type Gate struct {
	db  *database.DB
	now func() time.Time

	mu     sync.Mutex
	recent []time.Time     // approvals of new names, for the rate limit
	known  map[string]bool // names approved before (re-approved without counting)
}

// New returns a gate that reads hosts and the TLS settings from db.
func New(db *database.DB) *Gate {
	return &Gate{db: db, now: time.Now, known: map[string]bool{}}
}

// Check returns the HTTP status for a request about domain: 200 approves it, 403
// refuses a name no on-demand host serves, 429 refuses a new name over the rate limit.
func (g *Gate) Check(domain string) int {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || strings.ContainsAny(domain, " /*") {
		return http.StatusBadRequest
	}
	tc, err := g.db.GetTLSConfig()
	if err != nil {
		return http.StatusServiceUnavailable
	}
	hosts, err := g.db.ListHosts()
	if err != nil {
		return http.StatusServiceUnavailable
	}
	if !served(domain, hosts, tc) {
		return http.StatusForbidden
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.known[domain] {
		return http.StatusOK
	}
	if tc.OnDemandBurst > 0 && tc.OnDemandInterval > 0 {
		cut := g.now().Add(-time.Duration(tc.OnDemandInterval) * time.Second)
		keep := g.recent[:0]
		for _, t := range g.recent {
			if t.After(cut) {
				keep = append(keep, t)
			}
		}
		g.recent = keep
		if len(g.recent) >= tc.OnDemandBurst {
			return http.StatusTooManyRequests
		}
	}
	g.recent = append(g.recent, g.now())
	if len(g.known) < maxKnown {
		g.known[domain] = true
	}
	return http.StatusOK
}

// served reports whether an enabled HTTP host that uses on-demand TLS serves domain.
// A "*.example.com" hostname serves one label under example.com.
func served(domain string, hosts []models.Host, tc *models.TLSConfig) bool {
	for i := range hosts {
		h := &hosts[i]
		if !h.Enabled || h.Type == "l4" || !models.HostOnDemand(h, tc) {
			continue
		}
		for _, n := range caddyfile.SiteNames(h) {
			n = strings.ToLower(n)
			if hp, _, err := net.SplitHostPort(n); err == nil {
				n = hp
			}
			if n == domain {
				return true
			}
			if rest, ok := strings.CutPrefix(n, "*."); ok {
				if label, parent, ok := strings.Cut(domain, "."); ok && label != "" && parent == rest {
					return true
				}
			}
		}
	}
	return false
}

// ServeHTTP answers Caddy's ask requests.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != AskPath || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(g.Check(r.URL.Query().Get("domain")))
}

// Listen serves the gate on a loopback port and returns its ask URL. It reuses the port
// stored in app_state, so the generated Caddyfile stays the same across restarts.
func (g *Gate) Listen() (string, error) {
	var ln net.Listener
	if p, ok, _ := g.db.GetState(database.StateOnDemandAskPort); ok && p != "" {
		ln, _ = net.Listen("tcp", net.JoinHostPort("127.0.0.1", p))
	}
	if ln == nil {
		var err error
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return "", err
		}
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	_ = g.db.SetState(database.StateOnDemandAskPort, port)
	srv := &http.Server{Handler: g, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = ln.Close()
		}
	}()
	return "http://" + net.JoinHostPort("127.0.0.1", port) + AskPath, nil
}
