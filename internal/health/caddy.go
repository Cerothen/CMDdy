package health

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// HTTP checks are run by Caddy itself (reverse_proxy active health checks). CMDdy only
// writes the health_* options into the Caddyfile and reads each upstream's result from
// Caddy's metrics (caddy_reverse_proxy_upstreams_healthy), so a backend or a sign-in
// server going down or coming back never needs a reload. TCP and ping checks, which
// Caddy can't do, are still run by CMDdy.

// caddyPoll is how often CMDdy reads Caddy's health results (Caddy refreshes them
// every 10 seconds).
const caddyPoll = 5 * time.Second

// setCaddyTarget fills the Caddy side of an HTTP check: the URI, an optional separate
// health upstream, and the dial addresses Caddy reports the result under.
func (c *Config) setCaddyTarget(target, defaultPath string, ups []string) {
	c.ByCaddy = true
	c.Dials = ups
	c.URI = defaultPath
	switch {
	case strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://"):
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			p := u.Port()
			if p == "" {
				p = defaultPort(u.Scheme)
			}
			c.HealthUpstream = net.JoinHostPort(u.Hostname(), p)
			c.URI = u.RequestURI()
		}
	case strings.HasPrefix(target, "/"):
		c.URI = target
	}
	if c.URI == "" {
		c.URI = "/"
	}
}

// CaddyLines are the reverse_proxy options that make Caddy run the check: active
// (health_uri ...) or passive (fail_duration, max_fails, unhealthy_status).
func CaddyLines(c Config) []string {
	if c.ByCaddy && c.Mode == models.HealthHTTPPassive {
		return passiveLines(c, true)
	}
	if !c.ByCaddy || c.Mode != models.HealthHTTP {
		return nil
	}
	out := []string{"health_uri " + quoteArg(c.URI)}
	if c.HealthUpstream != "" {
		out = append(out, "health_upstream "+c.HealthUpstream)
	}
	if c.HostHeader != "" {
		// Caddy only has the block form: health_headers { Host <value> }.
		out = append(out, "health_headers {", "\tHost "+quoteArg(c.HostHeader), "}")
	}
	out = append(out, fmt.Sprintf("health_interval %ds", int(c.Interval.Seconds())))
	out = append(out, fmt.Sprintf("health_timeout %ds", int(c.Timeout.Seconds())))
	status, follow := caddyStatus(c.ExpectStatus)
	if status != "" {
		out = append(out, "health_status "+status)
	}
	if follow {
		out = append(out, "health_follow_redirects")
	}
	if c.ExpectBody != "" {
		out = append(out, "health_body "+quoteArg(regexp.QuoteMeta(c.ExpectBody)))
	}
	if c.FailThreshold > 1 {
		out = append(out, fmt.Sprintf("health_fails %d", c.FailThreshold))
	}
	return out
}

// passiveLines are Caddy's passive health options (reverse_proxy, or caddy-l4's proxy
// handler without unhealthy_status).
func passiveLines(c Config, httpStatus bool) []string {
	var out []string
	if d := strings.TrimSpace(c.FailDuration); d != "" {
		out = append(out, "fail_duration "+d)
	}
	if c.MaxFails > 0 {
		out = append(out, fmt.Sprintf("max_fails %d", c.MaxFails))
	}
	if httpStatus {
		if st := strings.Fields(strings.ReplaceAll(c.UnhealthyStatus, ",", " ")); len(st) > 0 {
			out = append(out, "unhealthy_status "+strings.Join(st, " "))
		}
	}
	return out
}

// L4Lines are the passive health options of a layer 4 host's proxy handler.
func L4Lines(h *models.Host, gs models.HealthSettings) []string {
	if h.Type != "l4" || !h.Enabled {
		return nil
	}
	c := Effective(h, gs)
	if !c.L4Passive {
		return nil
	}
	return passiveLines(c, false)
}

// caddyStatus turns an expected-status list into Caddy's health_status (one code or one
// class). Caddy's default is any 2xx; a list that also allows 3xx follows redirects.
func caddyStatus(spec string) (status string, follow bool) {
	parts := strings.FieldsFunc(strings.ToLower(spec), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
	if len(parts) == 0 {
		return "", false
	}
	allows3xx := false
	for _, p := range parts {
		for code := 300; code < 400; code += 7 {
			if statusMatches(code, p) {
				allows3xx = true
			}
		}
	}
	p := parts[0]
	if len(parts) == 1 {
		if n, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(n), false
		}
		if len(p) == 3 && strings.HasSuffix(p, "xx") {
			return p, false
		}
	}
	// Ranges and lists: the class of the first allowed code, following redirects when
	// redirects were allowed too (the page they lead to must then answer with it).
	if lo, _, ok := strings.Cut(p, "-"); ok {
		p = lo
	}
	if n, err := strconv.Atoi(strings.TrimSuffix(p, "xx")); err == nil {
		if n < 10 {
			n *= 100
		}
		class := fmt.Sprintf("%dxx", n/100)
		if class == "2xx" {
			class = ""
		}
		return class, allows3xx
	}
	return "", allows3xx
}

// quoteArg quotes a Caddyfile argument when needed. Backquotes keep backslashes (regular
// expressions) as they are.
func quoteArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"'{}`#\\") {
		return s
	}
	if !strings.Contains(s, "`") && !strings.ContainsAny(s, "\r\n") {
		return "`" + s + "`"
	}
	return strconv.Quote(s)
}

// RouteConfig is the health check of a route. A route without its own check type
// inherits the parent host's: it gets no check of its own (Inherit, Mode off), so no
// second probe runs. A route with its own type gets its own check on its upstreams,
// with its own health_uri and the parent's primary domain as Host header; when those
// upstreams are also the host's, the route's are written with a distinct dial name
// (Distinct) so Caddy keeps the two results apart.
func RouteConfig(host *models.Host, r *models.Route, gs models.HealthSettings) Config {
	off := Config{Mode: models.HealthOff}
	if r.Type != "reverse_proxy" || strings.TrimSpace(r.DestHost) == "" {
		return off
	}
	hh := r.Health
	if hh.Mode == "" || !models.HealthModeAllowed(models.HealthKindRoute, hh.Mode) {
		off.Covered = true
		return off
	}
	pseudo := models.Host{ID: host.ID, Type: "reverse_proxy", Enabled: host.Enabled && !r.Disabled, Hostnames: host.Hostnames,
		DestScheme: r.DestScheme, DestHost: r.DestHost, DestPort: r.DestPort, Health: hh}
	c := Effective(&pseudo, gs)
	c.PageEnabled = false // the host's page covers its routes
	if c.ByCaddy && overlaps(upstreams(&pseudo), upstreams(host)) {
		c.Distinct = true
		c.Dials = DistinctDials(c.Dials)
	}
	return c
}

// DistinctDials prefixes addresses with "tcp/", the name Caddy then reports them under.
func DistinctDials(dials []string) []string {
	out := make([]string, 0, len(dials))
	for _, d := range dials {
		if !strings.HasPrefix(d, "tcp/") {
			d = "tcp/" + d
		}
		out = append(out, d)
	}
	return out
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if strings.EqualFold(x, y) {
				return true
			}
		}
	}
	return false
}

// ---------- forward-auth providers ----------

// ProviderDial is the upstream address of a provider's internal proxy. The "tcp/"
// network prefix makes Caddy report its health under a name of its own, so a host that
// proxies to the same server never mixes its result with the sign-in check.
func ProviderDial(fa *models.ForwardAuthProvider) (dial string, tlsOn bool, ok bool) {
	u, err := url.Parse(strings.TrimSpace(fa.URL))
	if err != nil || u.Hostname() == "" {
		// A bare host:port.
		hst, port, err := net.SplitHostPort(strings.TrimSpace(fa.URL))
		if err != nil || hst == "" {
			return "", false, false
		}
		return "tcp/" + net.JoinHostPort(hst, port), false, true
	}
	p := u.Port()
	if p == "" {
		p = defaultPort(u.Scheme)
	}
	return "tcp/" + net.JoinHostPort(u.Hostname(), p), u.Scheme == "https", true
}

// DefaultProviderHealthPath is the health endpoint of the well-known sign-in servers.
func DefaultProviderHealthPath(preset string) string {
	switch strings.ToLower(preset) {
	case "authelia":
		return "/api/health"
	case "authentik":
		return "/-/health/live/"
	case "oauth2-proxy", "oauth2_proxy", "oauth2proxy", "keycloak", "kanidm", "zitadel":
		// Keycloak, Kanidm and Zitadel sign in through oauth2-proxy.
		return "/ping"
	case "tinyauth", "pocketid": // Pocket ID signs in through Tinyauth
		return "/api/healthz"
	}
	return ""
}

// ProviderHealthPath is the path Caddy checks on the provider ("" = passive checks only).
func ProviderHealthPath(fa *models.ForwardAuthProvider) string {
	if p := strings.TrimSpace(fa.HealthPath); p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return p
	}
	return DefaultProviderHealthPath(fa.Preset)
}

// ProviderLines are the health options of a provider's internal proxy. With a health
// path Caddy checks it actively; without one a failed sign-in request marks it down for
// fail_duration (passive).
func ProviderLines(fa *models.ForwardAuthProvider, gs models.HealthSettings) []string {
	if !fa.HealthCheck {
		return nil
	}
	c := ProviderConfig(fa, gs)
	if path := ProviderHealthPath(fa); path != "" {
		out := []string{"health_uri " + quoteArg(path),
			fmt.Sprintf("health_interval %ds", int(c.Interval.Seconds())),
			fmt.Sprintf("health_timeout %ds", int(c.Timeout.Seconds()))}
		if c.FailThreshold > 1 {
			out = append(out, fmt.Sprintf("health_fails %d", c.FailThreshold))
		}
		return out
	}
	return []string{"fail_duration 30s", "max_fails 1"}
}

// UnixSockets reports whether internal proxies listen on Unix sockets on this system.
func UnixSockets() bool { return runtime.GOOS != "windows" }

// AuthPortBase is the first loopback port of the internal sign-in proxies where Unix
// sockets aren't used (provider n listens on AuthPortBase+n).
const AuthPortBase = 47800

// InternalAuthAddr is where a provider's internal proxy listens: a Unix socket in
// <dataDir>/run, or a loopback port when sockets aren't available (Windows) or the
// socket path would be too long. bind is for the site's bind directive, upstream for
// forward_auth / reverse_proxy.
func InternalAuthAddr(dataDir string, providerID int64) (bind, upstream, site string) {
	if UnixSockets() {
		p := filepath.Join(RunDir(dataDir), fmt.Sprintf("auth-%d.sock", providerID))
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if len(p) < 100 && !strings.ContainsAny(p, " \t\"'{}") {
			return "unix/" + p, "unix/" + p, "http://"
		}
	}
	port := AuthPortBase + int(providerID%1000)
	return "127.0.0.1", fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("http://:%d", port)
}

// RunDir holds the internal proxies' Unix sockets.
func RunDir(dataDir string) string { return filepath.Join(dataDir, "run") }

// Dials lists a host's upstream addresses as Caddy names them (host:port).
func Dials(h *models.Host) []string { return upstreams(h) }
