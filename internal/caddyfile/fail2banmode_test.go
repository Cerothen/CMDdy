package caddyfile

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// fail2banModeScenario has one host per fail2ban mode, a banned IPv4 and IPv6 range on
// every host and a single banned address.
func fail2banModeScenario(t *testing.T, allHosts bool) *Generator {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SaveGlobalSettings(&models.GlobalSettings{Fail2BanAllHosts: allHosts}); err != nil {
		t.Fatal(err)
	}
	ts := models.DefaultThreatSettings()
	ts.IgnoreLAN = false
	if err := db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	for _, h := range []models.Host{
		{Name: "Inherit", Hostnames: "inherit.example.com"},
		{Name: "On", Hostnames: "on.example.com", Fail2BanMode: "on"},
		{Name: "Off", Hostnames: "off.example.com", Fail2BanMode: "off"},
	} {
		h.Enabled, h.Type, h.Port443 = true, "reverse_proxy", true
		h.DestScheme, h.DestHost, h.DestPort = "http", "127.0.0.1", "3000"
		if _, err := db.CreateHost(&h); err != nil {
			t.Fatal(err)
		}
	}
	exp := time.Now().Add(time.Hour)
	for _, ip := range []string{"203.0.113.0/24", "2001:db8::/48", "198.51.100.9"} {
		if _, err := db.CreateBan(&models.Ban{IP: ip, Reason: "test", Source: "manual", CreatedAt: time.Now(), ExpiresAt: &exp}); err != nil {
			t.Fatal(err)
		}
	}
	return New(db, tmp, "http://localhost:2019")
}

func TestFail2BanModeInheritsGlobal(t *testing.T) {
	for _, all := range []bool{false, true} {
		out, err := fail2banModeScenario(t, all).Render()
		if err != nil {
			t.Fatal(err)
		}
		out = expandSnippets(out)
		want := map[string]bool{"inherit.example.com": all, "on.example.com": true, "off.example.com": false}
		for site, on := range want {
			b := siteBlock(t, out, "https://"+site+" {")
			if strings.Contains(b, "@cmddy_fail2ban fail2ban ") != on {
				t.Errorf("global %v: %s fail2ban = %v, want %v:\n%s", all, site, !on, on, b)
			}
			ranges := "@cmddy_fail2ban_ranges remote_ip 2001:db8::/48 203.0.113.0/24\n"
			if strings.Contains(b, ranges) != on || strings.Contains(b, "abort @cmddy_fail2ban_ranges\n") != on {
				t.Errorf("global %v: %s range ban = %v, want %v:\n%s", all, site, !on, on, b)
			}
		}
	}
}

func TestFail2BanRangesCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	gen := fail2banModeScenario(t, true)
	ts := models.DefaultThreatSettings()
	ts.IgnoreIPs = "198.51.100.4\n10.0.0.0/8"
	if err := gen.db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(expandSnippets(out), "\tremote_ip 2001:db8::/48 203.0.113.0/24\n") {
		t.Fatalf("whitelisted range matcher missing:\n%s", out)
	}
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejects it: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
	}
}

// A host with fail2ban "on" that leaves out the bans of every host gets no global ranges.
func TestFail2BanRangesExcludeGlobal(t *testing.T) {
	gen := fail2banModeScenario(t, true)
	h := models.Host{Name: "Own", Hostnames: "own.example.com", Fail2BanMode: "on", Threat: models.HostThreat{ExcludeGlobalBans: true},
		Enabled: true, Type: "reverse_proxy", Port443: true, DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000"}
	if _, err := gen.db.CreateHost(&h); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	out = expandSnippets(out)
	if b := siteBlock(t, out, "https://own.example.com {"); strings.Contains(b, "@cmddy_fail2ban_ranges") || !strings.Contains(b, "@cmddy_fail2ban fail2ban ") {
		t.Errorf("own-bans-only host:\n%s", b)
	}
	if b := siteBlock(t, out, "https://inherit.example.com {"); !strings.Contains(b, "@cmddy_fail2ban_ranges") {
		t.Errorf("inheriting host lost the global ranges:\n%s", b)
	}
}
