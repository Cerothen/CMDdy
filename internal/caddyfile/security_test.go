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

// buildSecurityScenario covers fail2ban, CrowdSec, one-per-line fields and wildcard certificates.
func buildSecurityScenario(t *testing.T) (*Generator, string) {
	t.Helper()
	return buildSecurityScenarioWith(t, nil)
}

// buildSecurityScenarioWith lets a test change the threat settings first.
func buildSecurityScenarioWith(t *testing.T, edit func(*models.ThreatSettings)) (*Generator, string) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SaveGlobalSettings(&models.GlobalSettings{UnknownHostAction: "none",
		CrowdSecAPIURL: "http://127.0.0.1:8080", CrowdSecAPIKey: "test-key", CrowdSecTickerInterval: "15s"}); err != nil {
		t.Fatal(err)
	}
	ts := models.DefaultThreatSettings()
	ts.IgnoreIPs = "203.0.113.50"
	ts.CrowdSecIgnoreIPs = "198.51.100.0/24"
	if edit != nil {
		edit(&ts)
	}
	if err := db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveTLSConfig(&models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "production",
		DNSProvider: "cloudflare", DNSCredentials: `{"api_token":"Abcdefghijklmnopqrstuvwxyz0123456789ABCD"}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateWildcardCert(&models.WildcardCert{Domain: "example.com", Enabled: true, Notes: "shared"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateWildcardCert(&models.WildcardCert{Domain: "off.example.net", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	mk := func(h models.Host) int64 {
		h.Enabled = true
		id, err := db.CreateHost(&h)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mk(models.Host{Name: "Guarded", Hostnames: "a.example.com\nb.example.com", Type: "reverse_proxy", Port443: true,
		DestHost: "127.0.0.1", DestPort: "3000", SecurityTag: "prod\nmedia", Fail2BanMode: "on", CrowdSecMode: "on",
		IPMatchType: "remote_ip", IPMatchValues: "10.0.0.0/8\n192.168.0.0/16", IPMatchNot: true})
	mk(models.Host{Name: "Own banfile", Hostnames: "c.example.com", Type: "custom", Port443: true, CustomConfig: "respond ok",
		Fail2BanMode: "on", Fail2BanFile: "bans/custom-ips"})
	mk(models.Host{Name: "L4 guarded", Type: "l4", L4Protocol: "tcp", CustomPorts: "2222", L4Matcher: "ssh",
		DestHost: "10.0.0.2", DestPort: "22", CrowdSecMode: "on"})
	if err := os.MkdirAll(filepath.Join(tmp, "bans"), 0o755); err != nil {
		t.Fatal(err)
	}
	return New(db, tmp, "http://localhost:2019"), tmp
}

func TestSecurityScenarioContent(t *testing.T) {
	gen, tmp := buildSecurityScenario(t)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	out = ExpandSnippets(out) // keeps quoted arguments (Windows paths) as written
	want := []string{
		"\tcrowdsec {\n\t\tapi_url http://127.0.0.1:8080\n\t\tapi_key test-key\n\t\tticker_interval 15s\n\t}",
		"https://a.example.com, https://b.example.com {",
		"# Security tags: prod, media",
		"@cmddy_fail2ban {\n\t\t\tfail2ban " + quoteIfNeeded(filepath.Join(tmp, "fail2ban", "host-1.ips")) + "\n\t\t\tnot remote_ip private_ranges 203.0.113.50\n\t\t}",
		"log_append @cmddy_fail2ban <cmddy_block fail2ban\n\t\tabort @cmddy_fail2ban\n",
		"@cmddy_crowdsec not remote_ip 198.51.100.0/24\n\t\tlog_append @cmddy_crowdsec cmddy_crowdsec on\n\t\tcrowdsec @cmddy_crowdsec\n",
		"@cmddy_ip_blocked remote_ip 10.0.0.0/8 192.168.0.0/16",
		"fail2ban " + quoteIfNeeded(filepath.Join(tmp, "fail2ban", "host-2.ips")),
		"@cmddy_fail2ban_2 {\n\t\t\tfail2ban " + quoteIfNeeded(filepath.Join(tmp, "bans", "custom-ips")),
		"abort @cmddy_fail2ban_2\n",
		"@h3_wl {\n\t\t\t\tssh\n\t\t\t\tremote_ip 198.51.100.0/24\n\t\t\t}",
		"ssh\n",
		"*.example.com, example.com {\n",
		"\t\trespond \"404 Not Found\" 404\n\t}\n}",
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
	// The L4 route must AND the crowdsec matcher.
	if i := strings.Index(out, "@h3 {"); i < 0 || !strings.Contains(out[i:i+80], "crowdsec") {
		t.Errorf("L4 matcher set without crowdsec")
	}
	if _, err := os.Stat(filepath.Join(tmp, "fail2ban")); err != nil {
		t.Errorf("default fail2ban folder not created: %v", err)
	}
	if strings.Contains(out, "off.example.net") {
		t.Errorf("disabled wildcard was generated")
	}
	if t.Failed() {
		t.Log(out)
	}
}

// TestBlockResponses checks the 403 / abort choice for fail2ban and CrowdSec.
func TestBlockResponses(t *testing.T) {
	gen, _ := buildSecurityScenarioWith(t, func(ts *models.ThreatSettings) {
		ts.Fail2BanResponse = "403"
		ts.CrowdSecResponse = "abort"
	})
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	out = ExpandSnippets(out) // keeps quoted arguments (Windows paths) as written
	for _, w := range []string{
		"respond @cmddy_fail2ban \"Forbidden\" 403\n",
		"respond @cmddy_fail2ban_2 \"Forbidden\" 403\n",
		"\t\tenable_caddy_error\n",
		"handle_errors {\n",
		"@cmddy_crowdsec_abort vars crowdsec.remediation ban captcha\n",
		"log_append @cmddy_crowdsec_abort <cmddy_block crowdsec\n",
		"abort @cmddy_crowdsec_abort\n",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
	if strings.Contains(out, "abort @cmddy_fail2ban") {
		t.Errorf("fail2ban should answer 403, not abort")
	}
	if t.Failed() {
		t.Log(out)
	}
	// Default CrowdSec response (403) adds no error handling.
	gen, _ = buildSecurityScenario(t)
	if out, _ = gen.Render(); strings.Contains(out, "enable_caddy_error") || strings.Contains(out, "cmddy_crowdsec_abort") {
		t.Errorf("403 CrowdSec response should not enable caddy errors")
	}
}

func TestWildcardHelpers(t *testing.T) {
	if d := WildcardDomainOf("https://app.example.com:8443"); d != "example.com" {
		t.Errorf("WildcardDomainOf = %q", d)
	}
	if d := WildcardDomainOf("*.example.com"); d != "" {
		t.Errorf("wildcard hostname should not map: %q", d)
	}
	for in, want := range map[string]string{"*.Example.com.": "example.com", "lan.example.org": "lan.example.org"} {
		if got, err := NormalizeWildcardDomain(in); err != nil || got != want {
			t.Errorf("NormalizeWildcardDomain(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "localhost", "exa mple.com", "*.*.x.com"} {
		if _, err := NormalizeWildcardDomain(bad); err == nil {
			t.Errorf("NormalizeWildcardDomain(%q) should fail", bad)
		}
	}
}

// TestSecurityCaddyValidate validates the scenario with a Caddy built with caddy-l4,
// caddy-fail2ban and the CrowdSec bouncer (http + layer4). Set CADDY_SEC_BIN to run it.
func TestSecurityCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_SEC_BIN")
	for _, alt := range []bool{false, true} {
		gen, _ := buildSecurityScenarioWith(t, func(ts *models.ThreatSettings) {
			if alt {
				ts.Fail2BanResponse, ts.CrowdSecResponse = "403", "abort"
			}
		})
		gs, err := gen.db.GetGlobalSettings()
		if err != nil {
			t.Fatal(err)
		}
		gs.AppSecAllHosts, gs.AppSecURL, gs.AppSecFailOpen = true, "http://127.0.0.1:7422", alt
		if err := gen.db.SaveGlobalSettings(gs); err != nil {
			t.Fatal(err)
		}
		out, err := gen.Generate()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate")
		res, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("caddy adapt --validate failed (alt=%v): %v\n%s\n--- Caddyfile ---\n%s", alt, err, res, out)
		}
	}
}

// A wildcard certificate also covers its bare domain, unless a host serves that name.
func TestWildcardCoversApex(t *testing.T) {
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SaveTLSConfig(&models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "production",
		DNSProvider: "cloudflare", DNSCredentials: `{"api_token":"Abcdefghijklmnopqrstuvwxyz0123456789ABCD"}`}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"example.com", "example.org"} {
		if _, err := db.CreateWildcardCert(&models.WildcardCert{Domain: d, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.CreateHost(&models.Host{Name: "Apex", Hostnames: "example.org", Type: "reverse_proxy", Enabled: true, Port443: true,
		DestHost: "127.0.0.1", DestPort: "3000"}); err != nil {
		t.Fatal(err)
	}
	out, err := New(db, tmp, "http://localhost:2019").Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "\n*.example.com, example.com {\n") {
		t.Errorf("bare domain not added to the wildcard block:\n%s", out)
	}
	if !strings.Contains(out, "\n*.example.org {\n") || strings.Contains(out, "*.example.org, example.org") {
		t.Errorf("bare domain served by a host must stay in the host's block:\n%s", out)
	}
}
