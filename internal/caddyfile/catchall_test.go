package caddyfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// catchAllScenario has an unknown hosts fallback and a wildcard certificate site, with
// every global blocking setting on: the ban engine, CrowdSec (closing the connection),
// a GeoIP block-list, the firewall and a rate limit applied to all hosts.
func catchAllScenario(t *testing.T, ts models.ThreatSettings) (*Generator, string) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SaveGlobalSettings(&models.GlobalSettings{UnknownHostAction: "444", GeoIPMode: "blacklist", GeoIPCountries: "CN",
		CrowdSecAPIKey: "test-key"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRateLimitSettings(models.RateLimitSettings{ApplyToAll: true,
		Zones: []models.RateLimitZone{{Name: "per ip", Key: "ip", Events: 100, WindowSec: 60}}}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveWAFSettings(models.WAFSettings{Mode: "block", Paranoia: 1, AnomalyThreshold: 5}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveTLSConfig(&models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "production"}); err != nil {
		t.Fatal(err)
	}
	dns, _ := db.CreateDNSProviderConfig(&models.DNSProviderConfig{Name: "Main", Provider: "cloudflare", Credentials: `{"api_token":"tok"}`})
	if err := db.SetDefaultDNSProvider(dns); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateWildcardCert(&models.WildcardCert{Domain: "example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateHost(&models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Enabled: true, Port443: true,
		DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000"}); err != nil {
		t.Fatal(err)
	}
	return New(db, tmp, "http://localhost:2019"), tmp
}

func siteBlock(t *testing.T, out, head string) string {
	t.Helper()
	i := strings.Index(out, head)
	if i < 0 {
		t.Fatalf("no %q block:\n%s", head, out)
	}
	end := strings.Index(out[i:], "\n}\n")
	if end < 0 {
		t.Fatalf("unterminated %q block", head)
	}
	return out[i : i+end+3]
}

// TestCatchAllSitesGetGlobalBlocking checks that the unknown hosts fallback and the
// wildcard certificate sites run every global check, in severity order (connection
// drops, then 403, then 429), before the unknown hosts response.
func TestCatchAllSitesGetGlobalBlocking(t *testing.T) {
	ts := models.DefaultThreatSettings()
	ts.CrowdSecResponse = "abort"
	gen, tmp := catchAllScenario(t, ts)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "\tcrowdsec {\n\t\tapi_url ") {
		t.Errorf("global crowdsec app missing")
	}
	banFile := quoteIfNeeded(filepath.Join(tmp, "fail2ban", "host-0.ips"))
	for _, head := range []string{":80, :443 {", "*.example.com {"} {
		b := siteBlock(t, out, head)
		order := []string{
			"\tlog\n",
			"\troute {\n",
			"fail2ban " + banFile,
			"abort @cmddy_fail2ban\n",
			"\t\tcrowdsec\n",
			"respond @cmddy_geoblock \"Forbidden\" 403\n",
			"import cmddy_waf On 1 5 0\n",
			"\t\trate_limit {\n",
			"zone cmddy_h0_g_per_ip {",
			"\t\tabort\n",
			"\t}\n\thandle_errors {\n",
			"abort @cmddy_crowdsec_abort\n",
		}
		at := 0
		for _, w := range order {
			i := strings.Index(b[at:], w)
			if i < 0 {
				t.Fatalf("%s: %q missing or out of order:\n%s", head, w, b)
			}
			at += i + len(w)
		}
	}
	if !strings.Contains(out, "(cmddy_waf) {") {
		t.Errorf("shared firewall snippet not defined")
	}
}

// TestCatchAllSitesWithoutChecks checks that a catch-all with no global checks on keeps
// its plain response.
func TestCatchAllSitesWithoutChecks(t *testing.T) {
	gen, _ := catchAllScenario(t, models.ThreatSettings{})
	db := gen.db
	gs, _ := db.GetGlobalSettings()
	gs.GeoIPMode, gs.CrowdSecAPIKey = "", ""
	if err := db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRateLimitSettings(models.RateLimitSettings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveWAFSettings(models.WAFSettings{Mode: "off"}); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if b := siteBlock(t, out, ":80, :443 {"); b != ":80, :443 {\n\t# 444-style: close the connection without a response\n\tabort\n}\n" {
		t.Errorf("fallback = %q", b)
	}
	if b := siteBlock(t, out, "*.example.com {"); b != "*.example.com {\n\t# 444-style: close the connection without a response\n\tabort\n}\n" {
		t.Errorf("wildcard = %q", b)
	}
	if strings.Contains(out, "\tcrowdsec {") {
		t.Errorf("crowdsec app without an API key")
	}
}

// TestCatchAllSitesCaddyValidate has the prebuilt Caddy validate the catch-all sites with
// every global check on.
func TestCatchAllSitesCaddyValidate(t *testing.T) {
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	ts := models.DefaultThreatSettings()
	ts.CrowdSecResponse = "abort"
	gen, tmp := catchAllScenario(t, ts)
	// No GeoIP filter: validating it would need the country database.
	gs, _ := gen.db.GetGlobalSettings()
	gs.GeoIPMode = ""
	if err := gen.db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	caddyValidate(t, bin, tmp, out)
}

// caddyValidate writes the generated Caddyfile (Generate keeps it in memory) and has
// Caddy validate it.
func caddyValidate(t *testing.T, bin, dir, out string) {
	t.Helper()
	file := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(file, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", file, "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejects it: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
	}
}
