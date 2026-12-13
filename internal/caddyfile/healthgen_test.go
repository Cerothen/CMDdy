package caddyfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// healthScenario: a host with a Caddy-run HTTP check and forward auth, a route on the
// host's upstream (covered), a route on another backend with its own check, and a
// second host on the first host's backend without a check of its own.
func healthScenario(t *testing.T) (*database.DB, *Generator, string, int64, int64) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	hs := models.DefaultHealthSettings()
	hs.Mode = models.HealthOff
	if err := db.SaveHealthSettings(hs); err != nil {
		t.Fatal(err)
	}
	faID, _ := db.CreateForwardAuth(&models.ForwardAuthProvider{Name: "Authelia", URL: "http://authelia:9091", AuthPath: "/api/authz/forward-auth",
		TrustHeaders: "Remote-User\nRemote-Groups", HealthCheck: true, Preset: "authelia", ProxyPaths: "/outpost/*"})
	app, err := db.CreateHost(&models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Enabled: true, Port443: true,
		DestScheme: "http", DestHost: "10.0.0.10", DestPort: "8080", ForwardAuthID: &faID, AuthBypassPaths: "/public/*",
		Health: models.HostHealth{Mode: models.HealthHTTP, Target: "/healthz", ExpectStatus: "200", IntervalSec: 15, TimeoutSec: 3}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.CreateRoute(&models.Route{HostID: app, PathMatcher: "/same/*", Type: "reverse_proxy", DestScheme: "http", DestHost: "10.0.0.10", DestPort: "8080",
		ProxyHeaders: models.ProxyHeaders{XForwardedFor: true, XForwardedProto: true, XForwardedHost: true}})
	other, _ := db.CreateRoute(&models.Route{HostID: app, PathMatcher: "/api/*", Type: "reverse_proxy", DestScheme: "http", DestHost: "10.0.0.20,10.0.0.21", DestPort: "9000",
		LoadBalance: models.LoadBalance{Policy: "round_robin", Retries: 2},
		Health:      models.HostHealth{Mode: models.HealthHTTP, Target: "/api/health", ExpectBody: "ok (v1)"}})
	if _, err := db.CreateHost(&models.Host{Name: "Mirror", Hostnames: "mirror.example.com", Type: "reverse_proxy", Enabled: true, Port443: true,
		DestScheme: "http", DestHost: "10.0.0.10", DestPort: "8080", Health: models.HostHealth{Mode: models.HealthOff}}); err != nil {
		t.Fatal(err)
	}
	gen := New(db, tmp, "http://localhost:2019")
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return db, gen, out, app, other
}

func TestCaddyHealthChecksGenerated(t *testing.T) {
	_, gen, out, app, _ := healthScenario(t)
	_, sock, _ := health.InternalAuthAddr(gen.DataDir(), 1)
	for _, want := range []string{
		// Host check: Caddy runs it.
		"reverse_proxy http://10.0.0.10:8080 {", "health_uri /healthz", "health_interval 15s", "health_timeout 3s", "health_status 200",
		"health_headers {", "Host app.example.com",
		// Inherit Parent route on the host's backend: no probe, a distinct dial name.
		"reverse_proxy tcp/10.0.0.10:8080\n",
		// Route on another backend: its own check, load balancing kept.
		"lb_policy round_robin", "lb_retries 2", "health_uri /api/health", "health_body `ok \\(v1\\)`",
		// Forward auth through the internal, health-checked proxy.
		"forward_auth @auth_host_1_fa " + sock + " {", "vars " + authInFlightVar + " true", "vars " + authInFlightVar + " false",
		"@cmddy_fa_unavailable status 502 503 504", `error "sign-in service unavailable" 503`,
		"reverse_proxy tcp/authelia:9091 {", "health_uri /api/health", "header_up X-Forwarded-Proto {http.request.header.X-Forwarded-Proto}",
		"handle @cmddy_auth_pass_host_1 {\n\t\t\treverse_proxy " + sock,
		// Error pages served by Caddy.
		"handle_errors {", "@cmddy_auth_down vars " + authInFlightVar + " true", "@cmddy_backend_down expression `{err.status_code} in [502, 503, 504]`",
		health.CaddyPageFile(app), health.AuthCaddyPageFile(1),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The old file switches are gone for Caddy-checked hosts and sign-in servers.
	for _, gone := range []string{health.PageFile(app), "auth-1.down.html", "forward_auth http://authelia:9091"} {
		if strings.Contains(out, gone) {
			t.Errorf("still contains %q", gone)
		}
	}
	// The unchecked Mirror host on 10.0.0.10:8080 carries the host's check so Caddy's
	// per-address result isn't overwritten; the inheriting route runs no second probe.
	if n := strings.Count(out, "health_uri /healthz"); n != 2 {
		t.Errorf("health_uri /healthz written %d times, want 2:\n%s", n, out)
	}
	if _, err := os.Stat(filepath.Join(health.PageDir(gen.DataDir()), health.CaddyPageFile(app))); err != nil {
		t.Errorf("backend down page not written: %v", err)
	}
}

func TestRouteHealthConfig(t *testing.T) {
	db, _, _, app, other := healthScenario(t)
	host, _ := db.GetHost(app)
	routes, _ := db.ListRoutesByHost(app)
	gs := db.GetHealthSettings()
	for i := range routes {
		c := health.RouteConfig(host, &routes[i], gs)
		switch routes[i].ID {
		case other:
			if !c.ByCaddy || c.Covered || strings.Join(c.Dials, ",") != "10.0.0.20:9000,10.0.0.21:9000" || c.URI != "/api/health" {
				t.Errorf("own route check: %+v", c)
			}
		default:
			if c.Mode != models.HealthOff || !c.Covered {
				t.Errorf("inheriting route should have no check of its own: %+v", c)
			}
			// Overridden on the host's upstream: its own uri and Host header, distinct dial.
			r := routes[i]
			r.Health = models.HostHealth{Mode: models.HealthHTTP, Target: "/same/health"}
			c = health.RouteConfig(host, &r, gs)
			lines := strings.Join(health.CaddyLines(c), "|")
			if !c.Distinct || strings.Join(c.Dials, ",") != "tcp/10.0.0.10:8080" || !strings.Contains(lines, "health_uri /same/health") || !strings.Contains(lines, "health_headers {|\tHost app.example.com|}") {
				t.Errorf("overridden route: %+v %s", c, lines)
			}
		}
	}
}

func TestCaddyHealthValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Stock, "CADDY_STOCK_BIN")
	_, gen, _, _, _ := healthScenario(t)
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejected the health check configuration: %v\n%s", err, res)
	}
}

// temp_caddyfile reload mode: the down page switch is added to the running Caddyfile
// without anything else from the database.
func TestSpliceDownPage(t *testing.T) {
	db, gen, _, _, _ := healthScenario(t)
	id, err := db.CreateHost(&models.Host{Name: "Media", Hostnames: "media.example.com", Type: "reverse_proxy", Enabled: true, Port443: true,
		DestScheme: "http", DestHost: "10.0.0.30", DestPort: "8096", Health: models.HostHealth{Mode: models.HealthOff}})
	if err != nil {
		t.Fatal(err)
	}
	running, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := gen.SpliceDownPage(running, id); ok {
		t.Fatal("spliced a page for a host without a CMDdy check")
	}
	h, _ := db.GetHost(id)
	h.Health = models.HostHealth{Mode: models.HealthTCP}
	h.Notes = "unapplied edit"
	if err := db.UpdateHost(h); err != nil {
		t.Fatal(err)
	}
	out, ok := gen.SpliceDownPage(running, id)
	if !ok {
		t.Fatal("not spliced")
	}
	file := health.PageFile(id)
	if strings.Count(out, file) != 1 || !strings.Contains(out, "media.example.com {\n\timport "+snipDownPage+" @cmddy_backend_down ") {
		t.Errorf("switch not at the top of the site block:\n%s", out)
	}
	if !strings.Contains(out, "("+snipDownPage+") {") || !strings.Contains(out, "("+snipPage503+") {") {
		t.Error("the page switch snippets were not defined")
	}
	if strings.Contains(out, "unapplied edit") {
		t.Error("other unapplied changes were included")
	}
	if again, ok := gen.SpliceDownPage(out, id); !ok || again != out {
		t.Error("splicing twice should change nothing")
	}
}

// renderedFile writes the generated Caddyfile to a test file (CMDdy itself never writes it
// to disk) and returns its path.
func renderedFile(t *testing.T, gen *Generator) string {
	t.Helper()
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "Caddyfile")
	if err := os.WriteFile(p, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
