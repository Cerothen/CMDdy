package caddyfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/testcaddy"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// buildAccessScenario covers IP access lists, rate limits and caddy-security.
func buildAccessScenario(t *testing.T) (*Generator, string) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := os.WriteFile(filepath.Join(tmp, "blocked ips.txt"), []byte("# bad\n203.0.113.9\n198.51.100.0/24, 192.0.2.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	alID, err := db.CreateAccessList(&models.AccessList{Name: "Office", DefaultAction: "deny", DenyAction: "404", Rules: []models.AccessRule{
		{Action: "deny", Type: "file", Value: "blocked ips.txt\nmissing.txt"},
		{Action: "allow", Type: "lan"},
		{Action: "allow", Type: "ip", Value: "8.8.8.8 1.1.1.0/24", Comment: "partners"},
		{Action: "allow", Type: "host", Value: "home.example.org"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	al2, err := db.CreateAccessList(&models.AccessList{Name: "Public minus bad", DefaultAction: "allow", UseClientIP: true, Rules: []models.AccessRule{
		{Action: "deny", Type: "ip", Value: "203.0.113.0/24"},
		{Action: "deny", Type: "host", Value: "bad.example.org"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRateLimitSettings(models.RateLimitSettings{ApplyToAll: true, JitterPercent: 10, SweepIntervalSec: 60,
		Zones: []models.RateLimitZone{{Name: "Default", Key: "ip", Events: 300, WindowSec: 60}, {Name: "login", Key: "ip", Events: 5, WindowSec: 60, Paths: "/login*", Methods: "post", Shared: true}}}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveSecurityConfig(models.SecurityConfig{
		Portals: []models.SecurityPortal{{ID: 1, Name: "Main", Hostname: "auth.example.com", CookieDomain: "example.com",
			SigningKey: "0123456789abcdef0123456789abcdef", LocalStore: true, AdminEmails: "admin@example.com"}},
		Policies: []models.SecurityPolicy{{ID: 1, Name: "Users", PortalID: 1, ValidateBearer: true, InjectHeaders: true},
			{ID: 2, Name: "Broken", PortalID: 9}},
	}); err != nil {
		t.Fatal(err)
	}
	mk := func(h models.Host) {
		h.Enabled = true
		if _, err := db.CreateHost(&h); err != nil {
			t.Fatal(err)
		}
	}
	mk(models.Host{Name: "Office app", Hostnames: "office.example.com", Type: "reverse_proxy", Port443: true,
		DestHost: "127.0.0.1", DestPort: "3000", AccessListID: &alID,
		RateLimit: models.HostRateLimit{Mode: "both", Zones: []models.RateLimitZone{{Name: "api", Key: "header:X-Api-Key", Events: 10, WindowSec: 1, Paths: "/api/*"}}}})
	mk(models.Host{Name: "Secured", Hostnames: "app.example.com", Type: "reverse_proxy", Port443: true,
		DestHost: "127.0.0.1", DestPort: "3001", AccessListID: &al2, SecurityPolicyID: i64(1), AuthBypassPaths: "/public/*"})
	mk(models.Host{Name: "Broken policy", Hostnames: "broken.example.com", Type: "reverse_proxy", Port443: true,
		DestHost: "127.0.0.1", DestPort: "3002", SecurityPolicyID: i64(2), RateLimit: models.HostRateLimit{Mode: "off"}})
	return New(db, tmp), tmp
}

func TestAccessScenarioContent(t *testing.T) {
	gen, _ := buildAccessScenario(t)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"vars cmddy_acl none\n",
		"remote_ip 203.0.113.9 198.51.100.0/24 192.0.2.7\n",
		"# WARNING: rule 1 list file not found: missing.txt",
		"remote_ip private_ranges\n",
		"remote_host home.example.org\n",
		"client_ip 203.0.113.0/24\n",
		"remote_host forwarded bad.example.org\n",
		"@cmddy_acl_block vars cmddy_acl deny none\n",
		"@cmddy_acl_block vars cmddy_acl deny\n",
		"respond @cmddy_acl_block \"Not Found\" 404\n",
		"zone cmddy_h1_g_default {",
		"zone cmddy_g_login {",
		"method POST\n",
		"key {http.request.header.X-Api-Key}\n",
		"jitter 0.10\n",
		"sweep_interval 60s\n",
		"local identity store cmddy_local {",
		"authentication portal cmddy_portal_1 {",
		"match email admin@example.com",
		"\t\t\tcookie domain example.com\n\t\t\ttrust login redirect uri domain exact app.example.com path prefix /\n",
		"authorization policy cmddy_policy_1 {",
		"set auth url https://auth.example.com/\n",
		"# policy \"Broken\" skipped: its portal was deleted",
		"auth.example.com {\n\tlog\n\troute {\n\t\tauthenticate with cmddy_portal_1\n",
		"@cmddy_sec_2 not path /public/*\n",
		"route @cmddy_sec_2 {\n\t\t\tauthorize with cmddy_policy_1\n",
		"caddy-security policy unusable (its portal was deleted): deny everyone",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The "off" host has no rate limit.
	if i := strings.Index(out, "broken.example.com {"); i < 0 || strings.Contains(out[i:], "rate_limit") {
		t.Errorf("rate limit written for a host that turned it off")
	}
	if t.Failed() {
		t.Log(out)
	}
}

func TestAccessScenarioStockCaddy(t *testing.T) {
	t.Parallel()
	gen, _ := buildAccessScenario(t)
	gen.SetFeatures(func() (Features, bool) { return Features{}, true })
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"rate_limit", "remote_host ", "authorize with", "authenticate with", "security {"} {
		if strings.Contains(out, bad) {
			t.Errorf("stock Caddy output contains plugin directive %q", bad)
		}
	}
	if bin := testcaddy.Path(testcaddy.Stock, "CADDY_STOCK_BIN"); bin != "" {
		res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
		if err != nil {
			t.Fatalf("stock caddy validate failed: %v\n%s\n%s", err, res, out)
		}
	}
}

func TestAccessCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	gen, _ := buildAccessScenario(t)
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy validate failed: %v\n%s\n%s", err, res, out)
	}
}

// Every earlier scenario (fail2ban, CrowdSec, GeoIP, layer 4, DNS-01) must load on stock Caddy
// once the generator knows the plugins are missing.
func TestAllScenariosStockCaddy(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Stock, "CADDY_STOCK_BIN")
	stock := func() (Features, bool) { return Features{DNS: map[string]bool{}}, true }
	g1, _ := buildSecurityScenario(t)
	_, g2, _ := buildScenario(t)
	g3, _ := buildAccessScenario(t)
	for i, g := range []*Generator{g1, g2, g3} {
		g.SetFeatures(stock)
		out, err := g.Generate()
		if err != nil {
			t.Fatal(err)
		}
		res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, g), "--adapter", "caddyfile", "--validate").CombinedOutput()
		if err != nil {
			t.Errorf("scenario %d: stock caddy validate failed: %v\n%s\n%s", i+1, err, res, out)
		}
	}
}
