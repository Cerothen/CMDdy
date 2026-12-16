// Package health checks that each host's backend answers (TCP connect, ping, or an
// HTTP(S) request with an expected status and text), records the results in the host
// history, and turns on a "backend down" page in Caddy when a backend stays down.
//
// The page is switched without reloading Caddy: the generated site block serves it
// while the file data/health/host-<id>.down.html exists (Caddy's `file` matcher).
package health

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/hoststats"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Config is the effective health check of one host.
type Config struct {
	Mode          string
	Targets       []string // host:port (tcp), host (ping) or URL (http)
	Interval      time.Duration
	Timeout       time.Duration
	FailThreshold int
	ExpectStatus  string
	ExpectBody    string
	SkipTLSVerify bool
	PageEnabled   bool
	DownAfter     time.Duration
	// ByCaddy: Caddy runs this check (HTTP); CMDdy reads the result for Dials, the
	// upstream addresses as Caddy reports them.
	ByCaddy        bool
	Dials          []string
	URI            string // health_uri
	HealthUpstream string // health_upstream (a target on another address)
	HostHeader     string // health_headers { Host } (the host's primary domain)
	// Passive checks (HTTP Passive, L4 Passive).
	Passive         bool
	L4Passive       bool // caddy-l4 passive options on the layer4 proxy (Mode is off: CMDdy can't read it)
	FailDuration    string
	MaxFails        int
	UnhealthyStatus string
	// Distinct: the route's upstreams are written with a "tcp/" dial so Caddy keeps
	// its health apart from another handler's check of the same address.
	Distinct bool
	// Covered: a route that inherits the parent host's check (no check of its own).
	Covered bool
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// upstreams lists the host's backend addresses as host:port.
func upstreams(h *models.Host) []string {
	var out []string
	port := strings.TrimSpace(h.DestPort)
	for _, raw := range strings.FieldsFunc(h.DestHost, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		raw = strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://")
		if _, _, err := net.SplitHostPort(raw); err == nil {
			out = append(out, raw)
			continue
		}
		p := port
		if p == "" {
			p = defaultPort(h.DestScheme)
		}
		out = append(out, net.JoinHostPort(strings.Trim(raw, "[]"), p))
	}
	return out
}

// ResolveMode is the check type a host uses: its own when allowed for its kind,
// otherwise the global default as it applies to the kind (layer 4 UDP hosts are off by
// default; layer 4 TCP hosts get L4 Passive for a global HTTP Passive default).
func ResolveMode(h *models.Host, gs models.HealthSettings) string {
	kind := models.HealthKind(h)
	if m := h.Health.Mode; m != "" && models.HealthModeAllowed(kind, m) {
		return m
	}
	switch kind {
	case models.HealthKindL4UDP:
		return models.HealthOff
	case models.HealthKindL4TCP:
		if gs.Mode == models.HealthHTTPPassive {
			return models.HealthL4Passive
		}
	}
	return gs.Mode
}

// PrimaryDomain is the host's first domain, sent as the Host header of Caddy's active
// HTTP check ("" when it has none usable, e.g. a wildcard or an IP-only site).
func PrimaryDomain(h *models.Host) string {
	for _, raw := range strings.FieldsFunc(h.Hostnames, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' }) {
		d := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "http://"), "https://")
		d = strings.TrimRight(d, "/")
		if hst, _, err := net.SplitHostPort(d); err == nil {
			d = hst
		}
		if d == "" || strings.Contains(d, "*") || strings.HasPrefix(d, ":") {
			continue
		}
		return d
	}
	return ""
}

// Effective resolves a host's health check from its override and the global defaults.
func Effective(h *models.Host, gs models.HealthSettings) Config {
	gs = gs.Normalized()
	hh := h.Health
	c := Config{Mode: ResolveMode(h, gs), SkipTLSVerify: hh.SkipTLSVerify,
		PageEnabled: gs.DownPage, DownAfter: time.Duration(gs.DownAfterSec) * time.Second}
	target := strings.TrimSpace(hh.Target)
	if hh.Mode == "" || !models.HealthModeAllowed(models.HealthKind(h), hh.Mode) {
		// The global default only applies to hosts that have a backend to check.
		if target == "" && (h.Type == "static" || h.Type == models.TypeRedirect || h.Type == "custom" || strings.TrimSpace(h.DestHost) == "") {
			c.Mode = models.HealthOff
		}
	}
	if !h.Enabled {
		c.Mode = models.HealthOff
	}
	probe := gs.TCP
	switch c.Mode {
	case models.HealthPing:
		probe = gs.Ping
	case models.HealthHTTP:
		probe = models.HealthProbe{IntervalSec: gs.HTTPActive.IntervalSec, TimeoutSec: gs.HTTPActive.TimeoutSec, FailThreshold: 1}
		c.ExpectStatus = gs.HTTPActive.ExpectStatus
		c.ExpectBody = gs.ExpectBody
	case models.HealthHTTPPassive, models.HealthL4Passive:
		c.FailDuration, c.MaxFails, c.UnhealthyStatus = gs.HTTPPassive.FailDuration, gs.HTTPPassive.MaxFails, gs.HTTPPassive.UnhealthyStatus
		if d := strings.TrimSpace(hh.FailDuration); d != "" {
			c.FailDuration = d
		}
		if hh.MaxFails > 0 {
			c.MaxFails = hh.MaxFails
		}
		if u := strings.TrimSpace(hh.UnhealthyStatus); u != "" {
			c.UnhealthyStatus = u
		}
		if c.Mode == models.HealthL4Passive {
			c.UnhealthyStatus = ""
		}
	}
	c.Interval = time.Duration(probe.IntervalSec) * time.Second
	c.Timeout = time.Duration(probe.TimeoutSec) * time.Second
	c.FailThreshold = probe.FailThreshold
	if hh.IntervalSec >= 5 {
		c.Interval = time.Duration(hh.IntervalSec) * time.Second
	}
	if hh.TimeoutSec >= 1 {
		c.Timeout = time.Duration(hh.TimeoutSec) * time.Second
	}
	if c.Timeout >= c.Interval {
		c.Timeout = c.Interval - time.Second
	}
	if strings.TrimSpace(hh.ExpectStatus) != "" {
		c.ExpectStatus = strings.TrimSpace(hh.ExpectStatus)
	}
	if strings.TrimSpace(hh.ExpectBody) != "" {
		c.ExpectBody = strings.TrimSpace(hh.ExpectBody)
	}
	switch hh.DownPage {
	case "on":
		c.PageEnabled = true
	case "off":
		c.PageEnabled = false
	}
	if hh.DownAfterSec > 0 {
		c.DownAfter = time.Duration(hh.DownAfterSec) * time.Second
	} else if hh.DownAfterSec < 0 {
		c.PageEnabled = false
	}
	if h.Type == "l4" {
		c.PageEnabled = false // the page is HTTP only
	}

	ups := upstreams(h)
	if strings.HasPrefix(target, "/") && c.Mode != models.HealthHTTP {
		target = "" // a path only means something for HTTP checks
	}
	switch c.Mode {
	case models.HealthTCP:
		if target != "" {
			if u, err := url.Parse(target); err == nil && u.Host != "" {
				p := u.Port()
				if p == "" {
					p = defaultPort(u.Scheme)
				}
				target = net.JoinHostPort(u.Hostname(), p)
			}
			c.Targets = []string{target}
		} else {
			c.Targets = ups
		}
	case models.HealthPing:
		if target != "" {
			if u, err := url.Parse(target); err == nil && u.Host != "" {
				target = u.Hostname()
			} else if hst, _, err := net.SplitHostPort(target); err == nil {
				target = hst
			}
			c.Targets = []string{target}
		} else {
			for _, u := range ups {
				hst, _, _ := net.SplitHostPort(u)
				c.Targets = append(c.Targets, hst)
			}
		}
	case models.HealthHTTP:
		if target == "" {
			// health_uri is required; a host saved without one is not checked.
			c.Mode = models.HealthOff
			break
		}
		c.setCaddyTarget(target, "/", ups)
		c.HostHeader = PrimaryDomain(h)
		c.Targets = c.Dials
	case models.HealthHTTPPassive:
		c.ByCaddy, c.Passive, c.Dials, c.Targets = true, true, ups, ups
	case models.HealthL4Passive:
		// caddy-l4 has no health metrics to read: Caddy acts on it, CMDdy doesn't monitor it.
		c.Passive = true
		c.L4Passive = true
		c.Mode = models.HealthOff
		return c
	}
	if len(c.Targets) == 0 || (c.ByCaddy && len(c.Dials) == 0) {
		c.Mode = models.HealthOff
		c.ByCaddy = false
	}
	return c
}

// PageEnabledFor reports whether the generated Caddyfile should include the down-page
// switch CMDdy turns on and off (TCP and ping checks).
func PageEnabledFor(h *models.Host, gs models.HealthSettings) bool {
	c := Effective(h, gs)
	return c.Mode != models.HealthOff && !c.ByCaddy && c.PageEnabled && h.Type != "l4"
}

// CaddyPageFor reports whether the host's "backend down" page is served by Caddy's
// error handling (HTTP checks run by Caddy): shown as soon as Caddy finds no healthy
// upstream, with no switch from CMDdy.
func CaddyPageFor(h *models.Host, gs models.HealthSettings) bool {
	c := Effective(h, gs)
	return c.ByCaddy && c.PageEnabled && h.Type == "reverse_proxy"
}

// CaddyPageFile is the static "backend down" page Caddy serves for a host.
func CaddyPageFile(hostID int64) string { return fmt.Sprintf("host-%d.error.html", hostID) }

// AuthCaddyPageFile is the static "sign-in unavailable" page Caddy serves for a provider.
func AuthCaddyPageFile(providerID int64) string { return fmt.Sprintf("auth-%d.error.html", providerID) }

// PageDir is where the down pages live.
func PageDir(dataDir string) string { return filepath.Join(dataDir, "health") }

// PageFile is the down page of a host (exists only while the page is shown).
// Forward-auth providers are tracked under negative ids and get "auth-<id>" pages.
func PageFile(hostID int64) string {
	if hostID < 0 {
		return AuthPageFile(-hostID)
	}
	return fmt.Sprintf("host-%d.down.html", hostID)
}

// AuthPageFile is the "sign-in unavailable" page of a forward-auth provider.
func AuthPageFile(providerID int64) string { return fmt.Sprintf("auth-%d.down.html", providerID) }

// ProviderConfig is the health check of a forward-auth provider. Caddy runs it on the
// provider's internal proxy (see ProviderLines); CMDdy reads the result.
func ProviderConfig(fa *models.ForwardAuthProvider, gs models.HealthSettings) Config {
	gs = gs.Normalized()
	c := Config{Mode: models.HealthOff, Interval: time.Duration(gs.HTTPActive.IntervalSec) * time.Second, Timeout: time.Duration(gs.HTTPActive.TimeoutSec) * time.Second,
		FailThreshold: gs.TCP.FailThreshold, PageEnabled: gs.DownPage, DownAfter: time.Duration(gs.DownAfterSec) * time.Second}
	if c.Timeout >= c.Interval {
		c.Timeout = c.Interval - time.Second
	}
	if !fa.HealthCheck {
		return c
	}
	dial, _, ok := ProviderDial(fa)
	if !ok {
		return c
	}
	c.Mode, c.ByCaddy, c.Dials, c.FailThreshold = models.HealthHTTP, true, []string{dial}, 1
	c.URI = ProviderHealthPath(fa)
	c.Targets = []string{strings.TrimRight(fa.URL, "/") + c.URI}
	return c
}

// AuthPageEnabledFor reports whether hosts using this provider get the "sign-in unavailable" page.
func AuthPageEnabledFor(fa *models.ForwardAuthProvider, gs models.HealthSettings) bool {
	c := ProviderConfig(fa, gs)
	return c.Mode != models.HealthOff && c.PageEnabled
}

// ---------- probes ----------

// Result of one check of one target.
type Result struct {
	OK    bool
	Ms    float64
	Error string
}

func statusMatches(code int, spec string) bool {
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		part = strings.ToLower(strings.TrimSpace(part))
		if len(part) == 3 && strings.HasSuffix(part, "xx") && part[0] >= '1' && part[0] <= '5' {
			if code/100 == int(part[0]-'0') {
				return true
			}
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, e1 := strconv.Atoi(lo)
			b, e2 := strconv.Atoi(hi)
			if e1 == nil && e2 == nil && code >= a && code <= b {
				return true
			}
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n == code {
			return true
		}
	}
	return false
}

// ValidStatusSpec checks an expected-status list such as "200-399", "200,204" or "2xx".
func ValidStatusSpec(spec string) bool {
	if strings.TrimSpace(spec) == "" {
		return true
	}
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		p := strings.ToLower(part)
		if len(p) == 3 && strings.HasSuffix(p, "xx") && p[0] >= '1' && p[0] <= '5' {
			continue
		}
		if lo, hi, ok := strings.Cut(p, "-"); ok {
			a, e1 := strconv.Atoi(lo)
			b, e2 := strconv.Atoi(hi)
			if e1 != nil || e2 != nil || a < 100 || b > 599 || a > b {
				return false
			}
			continue
		}
		if n, err := strconv.Atoi(p); err != nil || n < 100 || n > 599 {
			return false
		}
	}
	return true
}

func probeTCP(ctx context.Context, addr string, timeout time.Duration) Result {
	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	ms := float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		return Result{Ms: ms, Error: cleanErr(err)}
	}
	conn.Close()
	return Result{OK: true, Ms: ms}
}

var pingTime = regexp.MustCompile(`(?i)time[=<]\s*([0-9.]+)\s*ms`)

func probePing(ctx context.Context, host string, timeout time.Duration) Result {
	// The host is passed to the ping command: never let it be read as an option.
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n") {
		return Result{Error: "invalid host name for ping"}
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", strconv.Itoa(int(timeout.Milliseconds())), host)
	} else {
		secs := int(timeout.Seconds())
		if secs < 1 {
			secs = 1
		}
		wait := strconv.Itoa(secs)
		if runtime.GOOS == "freebsd" || runtime.GOOS == "darwin" {
			wait = strconv.Itoa(secs * 1000) // BSD ping takes -W in milliseconds
		}
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", wait, host)
	}
	hideWindow(cmd)
	start := time.Now()
	out, err := cmd.CombinedOutput()
	ms := float64(time.Since(start).Microseconds()) / 1000
	text := string(out)
	if m := pingTime.FindStringSubmatch(text); m != nil {
		if v, e := strconv.ParseFloat(m[1], 64); e == nil {
			ms = v
		}
	}
	// Windows ping exits 0 for "Destination host unreachable"; a real reply has a TTL.
	if err == nil && strings.Contains(strings.ToUpper(text), "TTL=") {
		return Result{OK: true, Ms: ms}
	}
	if err == nil && runtime.GOOS != "windows" {
		return Result{OK: true, Ms: ms}
	}
	msg := "no reply"
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		low := strings.ToLower(l)
		if strings.Contains(low, "unreachable") || strings.Contains(low, "timed out") || strings.Contains(low, "could not find") || strings.Contains(low, "unknown host") || strings.Contains(low, "100% packet loss") {
			msg = l
			break
		}
	}
	if err != nil && strings.Contains(err.Error(), "executable file not found") {
		msg = "the ping command is not available on this system"
	}
	return Result{Ms: ms, Error: "ping " + host + ": " + msg}
}

func probeHTTP(ctx context.Context, target string, c Config) Result {
	tr := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: c.SkipTLSVerify}, //nolint:gosec // user option for self-signed backends
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: c.Timeout,
	}
	client := &http.Client{Transport: tr, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return Result{Error: err.Error()}
	}
	req.Header.Set("User-Agent", "cmddy-healthcheck/1")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return Result{Ms: float64(time.Since(start).Microseconds()) / 1000, Error: cleanErr(err)}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	ms := float64(time.Since(start).Microseconds()) / 1000
	if !statusMatches(resp.StatusCode, c.ExpectStatus) {
		return Result{Ms: ms, Error: fmt.Sprintf("HTTP %d (expected %s)", resp.StatusCode, c.ExpectStatus)}
	}
	if c.ExpectBody != "" && !strings.Contains(string(body), c.ExpectBody) {
		return Result{Ms: ms, Error: fmt.Sprintf("HTTP %d but the response does not contain %q", resp.StatusCode, c.ExpectBody)}
	}
	return Result{OK: true, Ms: ms}
}

func cleanErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && strings.Contains(s, "Get \"") {
		s = strings.TrimPrefix(s[strings.Index(s, "\": ")+3:], " ")
	}
	return s
}

// CheckOnce runs the configured probe against every target. The backend counts as up
// when any target passes.
func CheckOnce(ctx context.Context, c Config) Result {
	var errs []string
	var best Result
	for _, t := range c.Targets {
		var r Result
		switch c.Mode {
		case models.HealthTCP:
			r = probeTCP(ctx, t, c.Timeout)
		case models.HealthPing:
			r = probePing(ctx, t, c.Timeout)
		case models.HealthHTTP:
			r = probeHTTP(ctx, t, c)
		default:
			return Result{OK: true}
		}
		if r.OK {
			return r
		}
		best.Ms = r.Ms
		errs = append(errs, r.Error)
	}
	best.Error = strings.Join(errs, "; ")
	return best
}

// ---------- monitor ----------

type hostState struct {
	status    models.HealthStatus
	cfg       Config
	nextAt    time.Time
	running   bool
	downSince time.Time // start of the current failure streak
	name      string
	// Routes: the host the route belongs to, and its path.
	hostID int64
	path   string
	// Hosts: the forward-auth server of the host (0 = none).
	authID int64
}

// Monitor runs the checks for every host.
type Monitor struct {
	db      *database.DB
	dataDir string
	stats   *hoststats.Recorder

	mu       sync.Mutex
	hosts    map[int64]*hostState // hosts by id, forward-auth servers by -id
	routes   map[int64]*hostState // route checks by route id
	settings models.HealthSettings
	loadedAt time.Time

	// upstreams reads Caddy's health result per upstream dial address (1 healthy, 0 not).
	upstreams func() (map[string]float64, error)
	caddyErr  string

	// OnTransition is called (in its own goroutine) when a backend goes down or comes back up.
	OnTransition func(Transition)
	// OnPageShown is called (in its own goroutine) when a down page is switched on.
	OnPageShown func(id int64)
}

// NewMonitor creates a Monitor.
func NewMonitor(db *database.DB, dataDir string, stats *hoststats.Recorder) *Monitor {
	return &Monitor{db: db, dataDir: dataDir, stats: stats, hosts: map[int64]*hostState{}, routes: map[int64]*hostState{}}
}

// SetUpstreamSource sets how Caddy's upstream health is read (Caddy's metrics).
func (m *Monitor) SetUpstreamSource(fn func() (map[string]float64, error)) {
	m.mu.Lock()
	m.upstreams = fn
	m.mu.Unlock()
}

func checkedBy(c Config) string {
	switch {
	case c.Mode == models.HealthOff:
		return ""
	case c.ByCaddy:
		return "caddy"
	}
	return "cmddy"
}

// Invalidate reloads hosts and settings on the next tick.
func (m *Monitor) Invalidate() {
	m.mu.Lock()
	m.loadedAt = time.Time{}
	m.mu.Unlock()
}

func (m *Monitor) reloadLocked() {
	if time.Since(m.loadedAt) < 15*time.Second {
		return
	}
	m.loadedAt = time.Now()
	hosts, err := m.db.ListHosts()
	if err != nil {
		return
	}
	m.settings = m.db.GetHealthSettings()
	seen := map[int64]bool{}
	seenRoutes := map[int64]bool{}
	for i := range hosts {
		h := &hosts[i]
		seen[h.ID] = true
		cfg := Effective(h, m.settings)
		st := m.hosts[h.ID]
		if st == nil {
			st = &hostState{status: models.HealthStatus{HostID: h.ID, State: "unknown"}}
			// Resume an outage recorded before a restart.
			if ev := m.db.LastHealthEvent(h.ID); ev != nil && ev.State == "down" {
				st.downSince = ev.Time
			}
			m.hosts[h.ID] = st
		}
		changed := st.cfg.Mode != cfg.Mode || strings.Join(st.cfg.Targets, ",") != strings.Join(cfg.Targets, ",")
		st.cfg = cfg
		st.name = h.Name
		st.status.CheckedBy = checkedBy(cfg)
		st.authID = 0
		if h.ForwardAuthID != nil && *h.ForwardAuthID > 0 && h.Type != "l4" {
			st.authID = *h.ForwardAuthID
		}
		m.reloadRoutesLocked(h, seenRoutes)
		st.status.Mode = cfg.Mode
		st.status.Target = strings.Join(cfg.Targets, ", ")
		st.status.IntervalSec = int(cfg.Interval.Seconds())
		if cfg.Mode == models.HealthOff {
			st.status.State = "off"
			st.status.Failures = 0
			if m.stats != nil {
				m.stats.SetDown(h.ID, false)
			}
			st.downSince = time.Time{}
			m.setPageLocked(h.ID, st, false)
			continue
		}
		if changed {
			if st.status.State == "off" {
				st.status.State = "unknown"
			}
			st.nextAt = time.Time{}
		}
		if !cfg.PageEnabled {
			m.setPageLocked(h.ID, st, false)
		}
	}
	if fas, err := m.db.ListForwardAuths(); err == nil {
		for i := range fas {
			fa := &fas[i]
			id := -fa.ID
			seen[id] = true
			cfg := ProviderConfig(fa, m.settings)
			st := m.hosts[id]
			if st == nil {
				st = &hostState{status: models.HealthStatus{HostID: id, State: "unknown"}}
				if ev := m.db.LastHealthEvent(id); ev != nil && ev.State == "down" {
					st.downSince = ev.Time
				}
				m.hosts[id] = st
			}
			st.cfg = cfg
			st.name = fa.Name
			st.status.CheckedBy = checkedBy(cfg)
			st.status.Mode = cfg.Mode
			st.status.Target = strings.Join(cfg.Targets, ", ")
			st.status.IntervalSec = int(cfg.Interval.Seconds())
			if cfg.Mode == models.HealthOff {
				st.status.State = "off"
				st.status.Failures = 0
				st.downSince = time.Time{}
				m.setPageLocked(id, st, false)
			} else if st.status.State == "off" {
				st.status.State = "unknown"
			}
		}
	}
	for id, st := range m.hosts {
		if !seen[id] {
			m.setPageLocked(id, st, false)
			delete(m.hosts, id)
		}
	}
	for id := range m.routes {
		if !seenRoutes[id] {
			delete(m.routes, id)
		}
	}
}

// reloadRoutesLocked refreshes the checks of a host's routes.
func (m *Monitor) reloadRoutesLocked(h *models.Host, seen map[int64]bool) {
	if h.Type == "l4" || !h.Enabled {
		return
	}
	routes, err := m.db.ListEnabledRoutesByHost(h.ID)
	if err != nil {
		return
	}
	for i := range routes {
		r := &routes[i]
		cfg := RouteConfig(h, r, m.settings)
		var authID int64
		if r.AccessOverride && r.Access.ForwardAuthID != nil && *r.Access.ForwardAuthID > 0 {
			authID = *r.Access.ForwardAuthID
		}
		if cfg.Mode == models.HealthOff && authID == 0 {
			continue
		}
		seen[r.ID] = true
		st := m.routes[r.ID]
		if st == nil {
			st = &hostState{status: models.HealthStatus{HostID: h.ID, State: "unknown"}}
			m.routes[r.ID] = st
		}
		if st.cfg.Mode != cfg.Mode || strings.Join(st.cfg.Targets, ",") != strings.Join(cfg.Targets, ",") {
			st.nextAt = time.Time{}
			if cfg.Mode != models.HealthOff {
				st.status.State = "unknown"
			}
		}
		st.cfg = cfg
		st.hostID, st.path, st.authID = h.ID, r.PathMatcher, authID
		if st.path == "" {
			st.path = "/"
		}
		st.name = h.Name + " " + st.path
		st.status.Mode = cfg.Mode
		st.status.CheckedBy = checkedBy(cfg)
		st.status.Target = strings.Join(cfg.Targets, ", ")
		st.status.IntervalSec = int(cfg.Interval.Seconds())
		if cfg.Mode == models.HealthOff {
			st.status.State = "off"
		}
	}
}

// Run schedules checks until stop closes.
func (m *Monitor) Run(stop <-chan struct{}) {
	_ = os.MkdirAll(PageDir(m.dataDir), 0o755)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			m.tick()
		}
	}
}

func (m *Monitor) tick() {
	now := time.Now()
	m.mu.Lock()
	m.reloadLocked()
	var due, dueRoutes []int64
	caddyDue := false
	for id, st := range m.hosts {
		if st.cfg.Mode == models.HealthOff || st.running || now.Before(st.nextAt) {
			continue
		}
		if st.cfg.ByCaddy {
			caddyDue = true
			continue
		}
		st.running = true
		st.nextAt = now.Add(st.cfg.Interval)
		due = append(due, id)
	}
	for id, st := range m.routes {
		if st.cfg.Mode == models.HealthOff || st.running || now.Before(st.nextAt) {
			continue
		}
		if st.cfg.ByCaddy {
			caddyDue = true
			continue
		}
		st.running = true
		st.nextAt = now.Add(st.cfg.Interval)
		dueRoutes = append(dueRoutes, id)
	}
	src := m.upstreams
	m.mu.Unlock()
	for _, id := range due {
		go m.check(id)
	}
	for _, id := range dueRoutes {
		go m.checkRoute(id)
	}
	if caddyDue && src != nil {
		m.readCaddy(src, now)
	}
}

// readCaddy reads Caddy's upstream health once and records every check Caddy runs.
func (m *Monitor) readCaddy(src func() (map[string]float64, error), now time.Time) {
	m.mu.Lock()
	for _, st := range m.hosts {
		if st.cfg.ByCaddy && !now.Before(st.nextAt) {
			st.nextAt = now.Add(caddyPoll)
		}
	}
	for _, st := range m.routes {
		if st.cfg.ByCaddy && !now.Before(st.nextAt) {
			st.nextAt = now.Add(caddyPoll)
		}
	}
	m.mu.Unlock()
	health, err := src()
	m.mu.Lock()
	if err != nil {
		m.caddyErr = "Caddy's health results can't be read: " + err.Error()
	} else {
		m.caddyErr = ""
	}
	type res struct {
		id    int64
		route bool
		r     Result
	}
	var out []res
	collect := func(id int64, st *hostState, route bool) {
		if !st.cfg.ByCaddy || st.cfg.Mode == models.HealthOff {
			return
		}
		if err != nil {
			st.status.LastError = m.caddyErr
			return
		}
		r, ok := CaddyResult(st.cfg, health)
		if !ok {
			// Not reported (yet): Caddy isn't running this configuration, or it was just
			// reloaded and hasn't published the result. Keep the last state.
			if st.status.State == "unknown" {
				st.status.LastError = "waiting for Caddy's health check (apply the configuration if this stays)"
			}
			return
		}
		out = append(out, res{id, route, r})
	}
	for id, st := range m.hosts {
		collect(id, st, false)
	}
	for id, st := range m.routes {
		collect(id, st, true)
	}
	m.mu.Unlock()
	for _, x := range out {
		if x.route {
			m.recordRoute(x.id, x.r)
		} else {
			m.record(x.id, x.r)
		}
	}
}

// CaddyResult turns Caddy's per-upstream health into a check result: up when any of the
// check's upstreams is healthy (Caddy's load balancer can still use it). ok is false
// when Caddy reports none of them.
func CaddyResult(c Config, health map[string]float64) (Result, bool) {
	seen := false
	var downs []string
	for _, d := range c.Dials {
		v, found := health[d]
		if !found {
			continue
		}
		seen = true
		if v >= 1 {
			return Result{OK: true}, true
		}
		downs = append(downs, strings.TrimPrefix(d, "tcp/"))
	}
	if !seen {
		return Result{}, false
	}
	what := "Caddy's health check fails"
	if c.URI != "" {
		what += " (" + c.URI + ")"
	}
	return Result{Error: what + " for " + strings.Join(downs, ", ")}, true
}

func (m *Monitor) check(id int64) {
	m.mu.Lock()
	st := m.hosts[id]
	if st == nil {
		m.mu.Unlock()
		return
	}
	cfg := st.cfg
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout*time.Duration(len(cfg.Targets)+1))
	r := CheckOnce(ctx, cfg)
	cancel()
	m.record(id, r)
}

func (m *Monitor) checkRoute(id int64) {
	m.mu.Lock()
	st := m.routes[id]
	if st == nil {
		m.mu.Unlock()
		return
	}
	cfg := st.cfg
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout*time.Duration(len(cfg.Targets)+1))
	r := CheckOnce(ctx, cfg)
	cancel()
	m.recordRoute(id, r)
}

// recordRoute updates a route's state; a route going down or up is notified but not
// recorded as host downtime (the host is only partly affected).
func (m *Monitor) recordRoute(id int64, r Result) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.routes[id]
	if st == nil {
		return
	}
	st.running = false
	st.status.LastCheck = &now
	st.status.LastMs = r.Ms
	prev := st.status.State
	threshold := st.cfg.FailThreshold
	if st.cfg.ByCaddy || threshold < 1 {
		threshold = 1
	}
	if r.OK {
		st.status.Failures, st.status.LastError = 0, ""
		if prev != "up" {
			st.status.State, st.status.Since = "up", &now
			if prev == "down" {
				m.notify(Transition{ID: st.hostID, RouteID: id, Name: st.name, State: "up", Detail: "back up", Since: st.downSince})
			}
		}
		st.downSince = time.Time{}
		return
	}
	st.status.Failures++
	st.status.LastError = r.Error
	if st.downSince.IsZero() {
		st.downSince = now
	}
	if st.status.Failures >= threshold && prev != "down" {
		since := st.downSince
		st.status.State, st.status.Since = "down", &since
		m.notify(Transition{ID: st.hostID, RouteID: id, Name: st.name, State: "down", Detail: r.Error, Since: since})
	}
}

// CheckNow runs a check immediately and returns the new status.
func (m *Monitor) CheckNow(id int64) (models.HealthStatus, error) {
	m.mu.Lock()
	m.loadedAt = time.Time{}
	m.reloadLocked()
	st := m.hosts[id]
	if st == nil || st.cfg.Mode == models.HealthOff {
		m.mu.Unlock()
		return models.HealthStatus{HostID: id, State: "off"}, fmt.Errorf("health checks are off for this host")
	}
	cfg := st.cfg
	src := m.upstreams
	if cfg.ByCaddy {
		st.nextAt = time.Time{}
		m.mu.Unlock()
		if src == nil {
			return m.Status(id), fmt.Errorf("caddy's health results are not available")
		}
		m.readCaddy(src, time.Now())
		return m.Status(id), nil
	}
	st.nextAt = time.Now().Add(cfg.Interval)
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout*time.Duration(len(cfg.Targets)+1))
	r := CheckOnce(ctx, cfg)
	cancel()
	m.record(id, r)
	return m.Status(id), nil
}

func (m *Monitor) record(id int64, r Result) {
	now := time.Now()
	if m.stats != nil && id > 0 {
		m.stats.AddHealth(id, r.OK, r.Ms)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.hosts[id]
	if st == nil {
		return
	}
	st.running = false
	defer func() {
		if m.stats != nil && id > 0 {
			m.stats.SetDown(id, st.status.State == "down")
		}
	}()
	st.status.LastCheck = &now
	st.status.LastMs = r.Ms
	prev := st.status.State
	if r.OK {
		st.status.Failures = 0
		st.status.LastError = ""
		if prev != "up" {
			st.status.State = "up"
			st.status.Since = &now
			if prev == "down" {
				detail := "back up"
				if !st.downSince.IsZero() {
					detail = "back up after " + now.Sub(st.downSince).Round(time.Second).String()
				}
				_ = m.db.AddHealthEvent(id, now, "up", detail)
				m.notify(Transition{ID: id, Name: st.name, State: "up", Detail: detail, Since: st.downSince})
			} else if prev == "unknown" {
				if ev := m.db.LastHealthEvent(id); ev != nil && ev.State == "down" {
					_ = m.db.AddHealthEvent(id, now, "up", "back up")
				}
			}
		}
		st.downSince = time.Time{}
		m.setPageLocked(id, st, false)
		return
	}
	st.status.Failures++
	st.status.LastError = r.Error
	if st.downSince.IsZero() {
		st.downSince = now
	}
	threshold := st.cfg.FailThreshold
	if st.cfg.ByCaddy {
		threshold = 1 // Caddy already counted health_fails
	}
	if st.status.Failures >= threshold && prev != "down" {
		st.status.State = "down"
		since := st.downSince
		st.status.Since = &since
		if ev := m.db.LastHealthEvent(id); ev == nil || ev.State != "down" {
			_ = m.db.AddHealthEvent(id, now, "down", r.Error)
			m.notify(Transition{ID: id, Name: st.name, State: "down", Detail: r.Error, Since: since})
		}
	}
	// A monitor that was "unknown" stays unknown until FailThreshold is reached.
	if st.status.State == "down" && st.cfg.PageEnabled && !st.cfg.ByCaddy && now.Sub(st.downSince) >= st.cfg.DownAfter {
		m.setPageLocked(id, st, true)
	}
}

// setPageLocked creates or removes the down page file.
func (m *Monitor) setPageLocked(id int64, st *hostState, on bool) {
	p := filepath.Join(PageDir(m.dataDir), PageFile(id))
	if !on {
		if st.status.PageShown || fileExists(p) {
			_ = os.Remove(p)
		}
		st.status.PageShown = false
		return
	}
	if st.status.PageShown && fileExists(p) {
		return
	}
	_ = os.MkdirAll(PageDir(m.dataDir), 0o755)
	tmp := p + ".tmp"
	page := RenderPage(m.settings, st.name, st.downSince)
	if id < 0 {
		page = RenderAuthPage(m.settings, st.downSince)
	}
	if err := os.WriteFile(tmp, []byte(page), 0o644); err == nil {
		_ = os.Rename(tmp, p)
		st.status.PageShown = true
		if fn := m.OnPageShown; fn != nil {
			go fn(id)
		}
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Status returns a host's current status.
func (m *Monitor) Status(id int64) models.HealthStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadLocked()
	if st := m.hosts[id]; st != nil {
		return m.rollupLocked(id, st)
	}
	return models.HealthStatus{HostID: id, State: "off", Overall: "off"}
}

// All returns every host's status (forward-auth servers under negative ids).
func (m *Monitor) All() map[int64]models.HealthStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadLocked()
	out := map[int64]models.HealthStatus{}
	for id, st := range m.hosts {
		out[id] = m.rollupLocked(id, st)
	}
	return out
}

// authStateLocked is the state of a forward-auth server ("" when it isn't checked).
func (m *Monitor) authStateLocked(id int64) (state, name string) {
	st := m.hosts[-id]
	if st == nil || st.cfg.Mode == models.HealthOff {
		if st != nil {
			name = st.name
		}
		return "", name
	}
	return st.status.State, st.name
}

// rollupLocked adds the routes and the sign-in server to a host's own state:
// the host's backend down is a full loss (down), its sign-in server down is auth_down,
// and only a route (or a route's own sign-in server) down is a partial loss.
func (m *Monitor) rollupLocked(id int64, st *hostState) models.HealthStatus {
	s := st.status
	if id < 0 {
		s.Overall = s.State
		return s
	}
	s.Routes = nil
	routeDown, routeUnknown, routesChecked := false, false, false
	for rid, rs := range m.routes {
		if rs.hostID != id {
			continue
		}
		rh := models.RouteHealth{RouteID: rid, Path: rs.path, State: rs.status.State, Target: rs.status.Target, LastError: rs.status.LastError, Since: rs.status.Since}
		if rs.cfg.Mode == models.HealthOff {
			rh.State = "up"
			rh.Target, rh.LastError = "", ""
		}
		if rs.authID > 0 {
			if as, an := m.authStateLocked(rs.authID); as == "down" {
				rh.State = models.OverallAuthDown
				rh.LastError = "sign-in server " + an + " is down"
			}
		}
		if rs.cfg.Mode == models.HealthOff && rh.State == "up" && rs.authID == 0 {
			continue
		}
		routesChecked = true
		switch rh.State {
		case "down", models.OverallAuthDown:
			routeDown = true
		case "unknown":
			routeUnknown = true
		}
		s.Routes = append(s.Routes, rh)
	}
	sort.Slice(s.Routes, func(i, j int) bool { return s.Routes[i].Path < s.Routes[j].Path })
	authDown := false
	if st.authID > 0 {
		s.AuthID = st.authID
		s.AuthState, s.AuthName = m.authStateLocked(st.authID)
		authDown = s.AuthState == "down"
	}
	switch {
	case s.State == "down":
		s.Overall = models.OverallDown
	case authDown:
		s.Overall = models.OverallAuthDown
	case routeDown:
		s.Overall = models.OverallPartial
	case s.State == "up" || (s.State == "off" && routesChecked && !routeUnknown):
		s.Overall = models.OverallUp
	case s.State == "off" && !routesChecked && s.AuthState == "":
		s.Overall = "off"
	default:
		s.Overall = "unknown"
	}
	return s
}

// RenderPage builds the "backend down" page.
func RenderPage(s models.HealthSettings, hostName string, since time.Time) string {
	s = s.Normalized()
	sinceText := ""
	if !since.IsZero() {
		sinceText = since.Local().Format("2006-01-02 15:04")
	}
	repl := strings.NewReplacer("{host}", html.EscapeString(hostName), "{since}", html.EscapeString(sinceText))
	if strings.TrimSpace(s.PageHTML) != "" {
		return repl.Replace(s.PageHTML)
	}
	refresh := ""
	if s.RetryAfterSec > 0 {
		refresh = fmt.Sprintf(`<meta http-equiv="refresh" content="%d">`, s.RetryAfterSec)
	}
	msg := repl.Replace(html.EscapeString(s.PageMessage))
	msg = strings.ReplaceAll(msg, html.EscapeString(hostName), "<strong>"+html.EscapeString(hostName)+"</strong>")
	sinceLine := ""
	if sinceText != "" {
		sinceLine = `<p class="since">Unavailable since ` + html.EscapeString(sinceText) + `</p>`
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` + refresh + `
<title>` + html.EscapeString(s.PageTitle) + `</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#101418;color:#e6e9ee}
.box{max-width:520px;padding:40px 32px;text-align:center}.dot{width:14px;height:14px;border-radius:50%;background:#dc3c3d;display:inline-block;margin-bottom:18px;box-shadow:0 0 0 6px rgba(220,60,61,.2)}
h1{font-size:1.5rem;margin:0 0 12px}p{color:#a8b0bb;line-height:1.5;margin:6px 0}.since{font-size:.85rem}</style></head>
<body><div class="box"><span class="dot"></span><h1>` + html.EscapeString(s.PageTitle) + `</h1><p>` + msg + `</p>` + sinceLine + `</div></body></html>`
}

// EventsSince returns a host's up/down transitions since t (newest first), plus the
// event in effect at t so an outage that started earlier is still shown.
func (m *Monitor) EventsSince(id int64, t time.Time) ([]models.HealthEvent, error) {
	list, err := m.db.HealthEvents(id, t, 200)
	if err != nil {
		return nil, err
	}
	if before, err := m.db.HealthEventsBefore(id, t); err == nil && before != nil {
		list = append(list, *before)
	}
	return list, nil
}

// RenderAuthPage builds the "sign-in unavailable" page shown when a forward-auth server is down.
func RenderAuthPage(s models.HealthSettings, since time.Time) string {
	s = s.Normalized()
	s.PageHTML = ""
	s.PageTitle = "Sign-in temporarily unavailable"
	s.PageMessage = "The sign-in service for this site is not responding right now, so the site can't be opened. This page will retry automatically."
	return RenderPage(s, "", since)
}

// Transition is an up/down change reported to listeners (notifications).
type Transition struct {
	ID      int64 // host id, or -provider id for forward-auth servers
	RouteID int64 // set for a route's backend (ID is then its host)
	Name    string
	State   string // up or down
	Detail  string
	Since   time.Time
}

// Key identifies what the transition is about (host, provider or route).
func (t Transition) Key() string {
	if t.RouteID > 0 {
		return fmt.Sprintf("%d:r%d", t.ID, t.RouteID)
	}
	return strconv.FormatInt(t.ID, 10)
}

func (m *Monitor) notify(t Transition) {
	if m.OnTransition != nil {
		go m.OnTransition(t)
	}
}

// Providers returns the status of every forward-auth server, keyed by provider id.
func (m *Monitor) Providers() map[int64]models.HealthStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadLocked()
	out := map[int64]models.HealthStatus{}
	for id, st := range m.hosts {
		if id < 0 {
			s := st.status
			s.HostID = -id
			out[-id] = s
		}
	}
	return out
}
