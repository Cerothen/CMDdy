package caddyfile

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// redirectScenario: a host with Force HTTPS, a host on HTTPS only (Caddy's automatic
// redirect), and a host on HTTPS only without fail2ban. fail2ban closes the connection,
// GeoIP answers 403 and CrowdSec closes the connection.
func redirectScenario(t *testing.T) (*Generator, string) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SaveGlobalSettings(&models.GlobalSettings{CrowdSecAPIKey: "test-key"}); err != nil {
		t.Fatal(err)
	}
	ts := models.DefaultThreatSettings()
	ts.CrowdSecResponse = "abort"
	if err := db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	mk := func(h models.Host) {
		h.Enabled, h.Type, h.Port443 = true, "reverse_proxy", true
		h.DestScheme, h.DestHost, h.DestPort = "http", "127.0.0.1", "3000"
		if _, err := db.CreateHost(&h); err != nil {
			t.Fatal(err)
		}
	}
	mk(models.Host{Name: "Forced", Hostnames: "forced.example.com", Port80: true, ForceHTTPS: true, Fail2BanEnabled: true,
		CrowdSecEnabled: true, GeoIPMode: "blacklist", GeoIPCountries: "CN"})
	mk(models.Host{Name: "Auto", Hostnames: "auto.example.com", Fail2BanEnabled: true})
	mk(models.Host{Name: "Plain", Hostnames: "plain.example.com"})
	return New(db, tmp, "http://localhost:2019"), tmp
}

// TestHTTPSRedirectRunsAbortChecks checks that the HTTP sites that only redirect to
// HTTPS drop the clients that a check closes the connection on, before the redirect,
// and leave 403 answers to the HTTPS site.
func TestHTTPSRedirectRunsAbortChecks(t *testing.T) {
	t.Parallel()
	gen, tmp := redirectScenario(t)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	forced := siteBlock(t, out, "http://forced.example.com {")
	for _, w := range []string{
		"\troute {\n",
		"fail2ban " + quoteIfNeeded(filepath.Join(tmp, "fail2ban", "host-1.ips")),
		"abort @cmddy_fail2ban\n",
		"\t\tcrowdsec\n",
		"\t\tredir https://{host}{uri} permanent\n\t}\n",
		"\thandle_errors {\n",
		"abort @cmddy_crowdsec_abort\n",
	} {
		i := strings.Index(forced, w)
		if i < 0 {
			t.Fatalf("forced redirect: %q missing or out of order:\n%s", w, forced)
		}
		forced = forced[i+len(w):]
	}
	if b := siteBlock(t, out, "http://forced.example.com {"); strings.Contains(b, "geoblock") {
		t.Errorf("403 check on the redirect:\n%s", b)
	}
	if !strings.Contains(out, "respond @cmddy_geoblock \"Forbidden\" 403") {
		t.Errorf("403 check missing on the HTTPS site")
	}
	auto := siteBlock(t, out, "http://auto.example.com {")
	if !strings.Contains(auto, "abort @cmddy_fail2ban\n") || !strings.Contains(auto, "\t\tredir https://{host}{uri} permanent\n") {
		t.Errorf("automatic redirect not written with fail2ban:\n%s", auto)
	}
	if strings.Contains(out, "http://plain.example.com") {
		t.Errorf("host without connection-closing checks should keep Caddy's automatic redirect")
	}
}

// TestHTTPSRedirectWithoutChecks keeps the plain redirects when every check answers
// 403 instead of closing the connection.
func TestHTTPSRedirectWithoutChecks(t *testing.T) {
	t.Parallel()
	gen, _ := redirectScenario(t)
	ts := models.DefaultThreatSettings()
	ts.Fail2BanResponse, ts.CrowdSecResponse = "403", "403"
	if err := gen.db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if b := siteBlock(t, out, "http://forced.example.com {"); b != "http://forced.example.com {\n\tredir https://{host}{uri} permanent\n}\n" {
		t.Errorf("forced redirect = %q", b)
	}
	if strings.Contains(out, "http://auto.example.com") {
		t.Errorf("automatic redirect written without checks")
	}
}

func TestHTTPSRedirectCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	gen, _ := redirectScenario(t)
	// No GeoIP filter: validating it would need the country database.
	for _, h := range mustHosts(t, gen) {
		h.GeoIPMode = "none"
		if err := gen.db.UpdateHost(&h); err != nil {
			t.Fatal(err)
		}
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejects it: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
	}
}

func mustHosts(t *testing.T, gen *Generator) []models.Host {
	t.Helper()
	hosts, err := gen.db.ListHosts()
	if err != nil {
		t.Fatal(err)
	}
	return hosts
}
