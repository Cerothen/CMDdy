package health

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestCaddyStatusAndLines(t *testing.T) {
	for _, c := range []struct {
		spec, status string
		follow       bool
	}{{"200", "200", false}, {"2xx", "2xx", false}, {"200-399", "", true}, {"200,204", "", false}, {"401", "401", false}, {"", "", false}, {"2xx,3xx", "", true}} {
		s, f := caddyStatus(c.spec)
		if s != c.status || f != c.follow {
			t.Errorf("caddyStatus(%q) = %q %v, want %q %v", c.spec, s, f, c.status, c.follow)
		}
	}
	h := &models.Host{ID: 1, Enabled: true, Type: "reverse_proxy", Hostnames: "*.example.com\napp.example.com:8443", DestScheme: "http", DestHost: "10.0.0.5", DestPort: "8080",
		Health: models.HostHealth{Mode: models.HealthHTTP, Target: "https://10.0.0.9:9443/ready?full=1", ExpectBody: "a+b", IntervalSec: 20, TimeoutSec: 4, ExpectStatus: "200-399"}}
	c := Effective(h, models.DefaultHealthSettings())
	if !c.ByCaddy || strings.Join(c.Dials, ",") != "10.0.0.5:8080" || c.HealthUpstream != "10.0.0.9:9443" || c.URI != "/ready?full=1" {
		t.Fatalf("effective: %+v", c)
	}
	got := strings.Join(CaddyLines(c), "\n")
	for _, want := range []string{"health_uri /ready?full=1", "health_upstream 10.0.0.9:9443", "health_interval 20s", "health_timeout 4s", "health_follow_redirects", "health_body `a\\+b`", "health_headers {\n\tHost app.example.com\n}"} {
		if !strings.Contains(got, want) {
			t.Errorf("lines missing %q:\n%s", want, got)
		}
	}
	// HTTP active needs a path: without one the host isn't checked.
	h.Health = models.HostHealth{Mode: models.HealthHTTP}
	if c := Effective(h, models.DefaultHealthSettings()); c.Mode != models.HealthOff || CaddyLines(c) != nil {
		t.Errorf("http check without health_uri: %+v", c)
	}
	// HTTP passive: Caddy's passive options, host values over the defaults.
	h.Health = models.HostHealth{Mode: models.HealthHTTPPassive, MaxFails: 3}
	c = Effective(h, models.DefaultHealthSettings())
	if got := strings.Join(CaddyLines(c), "|"); !c.ByCaddy || got != "fail_duration 30s|max_fails 3|unhealthy_status 5xx" {
		t.Errorf("passive lines %q (%+v)", got, c)
	}
	// L4 passive on the layer4 proxy handler (no unhealthy_status there).
	l4 := &models.Host{Enabled: true, Type: "l4", L4Protocol: "udp", DestHost: "10.0.0.7", DestPort: "53", Health: models.HostHealth{Mode: models.HealthL4Passive, FailDuration: "1m"}}
	if got := strings.Join(L4Lines(l4, models.DefaultHealthSettings()), "|"); got != "fail_duration 1m|max_fails 1" {
		t.Errorf("l4 passive lines %q", got)
	}
	l4.Health.Mode = ""
	if got := L4Lines(l4, models.DefaultHealthSettings()); got != nil {
		t.Errorf("udp default should be off: %q", got)
	}
	// TCP and ping stay with CMDdy.
	h.Health = models.HostHealth{Mode: models.HealthTCP}
	if c := Effective(h, models.DefaultHealthSettings()); c.ByCaddy || CaddyLines(c) != nil {
		t.Errorf("tcp check marked as Caddy's: %+v", c)
	}
	if quoteArg(`a\b`) != "`a\\b`" || quoteArg("plain") != "plain" || quoteArg("") != "``" {
		t.Errorf("quoteArg")
	}
}

func TestProviderDialAndAddr(t *testing.T) {
	for _, c := range []struct {
		url, dial string
		tls       bool
	}{{"http://authelia:9091", "tcp/authelia:9091", false}, {"https://auth.example.com", "tcp/auth.example.com:443", true}, {"10.0.0.2:4180", "tcp/10.0.0.2:4180", false}} {
		d, tlsOn, ok := ProviderDial(&models.ForwardAuthProvider{URL: c.url})
		if !ok || d != c.dial || tlsOn != c.tls {
			t.Errorf("%s: %s %v %v", c.url, d, tlsOn, ok)
		}
	}
	if _, _, ok := ProviderDial(&models.ForwardAuthProvider{URL: "not a url"}); ok {
		t.Error("bad URL accepted")
	}
	// A short folder: on macOS t.TempDir() is too long for a socket path.
	bind, up, site := InternalAuthAddr("/tmp/cmddy-t", 3)
	if UnixSockets() {
		if !strings.HasPrefix(bind, "unix/") || bind != up || site != "http://" || !strings.HasSuffix(up, "auth-3.sock") {
			t.Errorf("unix: %s %s %s", bind, up, site)
		}
	} else if bind != "127.0.0.1" || up != "127.0.0.1:47803" || site != "http://:47803" {
		t.Errorf("tcp: %s %s %s", bind, up, site)
	}
	// A path too long for a socket falls back to a loopback port.
	if bind, _, _ := InternalAuthAddr("/"+strings.Repeat("x", 120), 1); bind != "127.0.0.1" {
		t.Errorf("long path: %s", bind)
	}
	if DefaultProviderHealthPath("authelia") != "/api/health" || DefaultProviderHealthPath("keycloak") != "/ping" || DefaultProviderHealthPath("pocketid") != "/api/healthz" || ProviderHealthPath(&models.ForwardAuthProvider{HealthPath: "ping"}) != "/ping" {
		t.Error("provider health path")
	}
	if l := ProviderLines(&models.ForwardAuthProvider{URL: "http://x:1", HealthCheck: true}, models.DefaultHealthSettings()); strings.Join(l, " ") != "fail_duration 30s max_fails 1" {
		t.Errorf("passive provider lines: %v", l)
	}
}

func TestCaddyResult(t *testing.T) {
	c := Config{Dials: []string{"a:1", "b:1"}, URI: "/h"}
	if _, ok := CaddyResult(c, map[string]float64{"x:1": 1}); ok {
		t.Error("unreported upstreams gave a result")
	}
	if r, ok := CaddyResult(c, map[string]float64{"a:1": 0, "b:1": 1}); !ok || !r.OK {
		t.Error("one healthy upstream should be up")
	}
	if r, ok := CaddyResult(c, map[string]float64{"a:1": 0, "b:1": 0}); !ok || r.OK || !strings.Contains(r.Error, "a:1, b:1") {
		t.Errorf("all down: %+v", r)
	}
}

// The host's own backend down is a full loss, its sign-in server down is auth_down, and
// only a route down is a partial loss. Routes on the host's upstreams aren't checked twice.
func TestRollup(t *testing.T) {
	dir := t.TempDir()
	db, err := database.New(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	gs := models.DefaultHealthSettings()
	_ = db.SaveHealthSettings(gs)
	fa, _ := db.CreateForwardAuth(&models.ForwardAuthProvider{Name: "Auth", URL: "http://auth:9091", HealthCheck: true, Preset: "authelia"})
	active := models.HostHealth{Mode: models.HealthHTTP, Target: "/"}
	id, _ := db.CreateHost(&models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Enabled: true,
		DestScheme: "http", DestHost: "app", DestPort: "80", ForwardAuthID: &fa, Health: active})
	same, _ := db.CreateRoute(&models.Route{HostID: id, PathMatcher: "/x/*", Type: "reverse_proxy", DestScheme: "http", DestHost: "app", DestPort: "80"})
	api, _ := db.CreateRoute(&models.Route{HostID: id, PathMatcher: "/api/*", Type: "reverse_proxy", DestScheme: "http", DestHost: "api", DestPort: "81", Health: active})
	// Inherit Parent: no check of its own, even on another backend.
	_, _ = db.CreateRoute(&models.Route{HostID: id, PathMatcher: "/y/*", Type: "reverse_proxy", DestScheme: "http", DestHost: "other", DestPort: "82"})

	var mu sync.Mutex
	state := map[string]float64{"app:80": 1, "api:81": 1, "tcp/auth:9091": 1}
	m := NewMonitor(db, dir, nil)
	m.SetUpstreamSource(func() (map[string]float64, error) {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]float64{}
		for k, v := range state {
			out[k] = v
		}
		return out, nil
	})
	set := func(k string, v float64) {
		mu.Lock()
		state[k] = v
		mu.Unlock()
		m.mu.Lock()
		m.loadedAt = time.Time{}
		m.reloadLocked()
		m.mu.Unlock()
		m.readCaddy(m.upstreams, time.Now())
	}
	set("app:80", 1)
	st := m.Status(id)
	if st.Overall != models.OverallUp || st.CheckedBy != "caddy" || st.AuthState != "up" || len(st.Routes) != 1 || st.Routes[0].RouteID != api {
		t.Fatalf("all up: %+v", st)
	}
	for _, r := range st.Routes {
		if r.RouteID == same {
			t.Error("the route on the host's upstream is checked twice")
		}
	}
	set("api:81", 0)
	if st = m.Status(id); st.Overall != models.OverallPartial || st.Routes[0].State != "down" {
		t.Fatalf("route down: %+v", st)
	}
	set("tcp/auth:9091", 0)
	if st = m.Status(id); st.Overall != models.OverallAuthDown || st.AuthState != "down" {
		t.Fatalf("auth down: %+v", st)
	}
	set("app:80", 0)
	if st = m.Status(id); st.Overall != models.OverallDown {
		t.Fatalf("host down: %+v", st)
	}
	set("app:80", 1)
	set("api:81", 1)
	set("tcp/auth:9091", 1)
	if st = m.Status(id); st.Overall != models.OverallUp {
		t.Fatalf("recovered: %+v", st)
	}
	if ev, _ := db.HealthEvents(id, time.Unix(0, 0), 10); len(ev) != 2 {
		t.Errorf("only the host's own outage is recorded as downtime: %+v", ev)
	}
	if p := m.Providers()[fa]; p.State != "up" || p.CheckedBy != "caddy" {
		t.Errorf("provider: %+v", p)
	}
}
