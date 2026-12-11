package caddyfile

import (
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// blockOrderScenario gives the Guarded host every kind of check: fail2ban, CrowdSec,
// client IP rules, LAN only, GeoIP, an IP access list, the firewall and a rate limit.
func blockOrderScenario(t *testing.T, edit func(*models.ThreatSettings), aclDeny string) *Generator {
	t.Helper()
	gen, _ := buildSecurityScenarioWith(t, edit)
	db := gen.db
	alID, err := db.CreateAccessList(&models.AccessList{Name: "Office", DefaultAction: "deny", DenyAction: aclDeny,
		Rules: []models.AccessRule{{Action: "allow", Type: "ip", Value: "198.51.100.7"}}})
	if err != nil {
		t.Fatal(err)
	}
	hosts, _ := db.ListHosts()
	for _, h := range hosts {
		if h.Name != "Guarded" {
			continue
		}
		h.LANOnly = true
		h.GeoIPMode, h.GeoIPCountries = "blacklist", "CN"
		h.AccessListID = &alID
		h.WAF = models.WAFSettings{Mode: "block", Paranoia: 1, AnomalyThreshold: 5}
		h.RateLimit = models.HostRateLimit{Mode: "custom", Zones: []models.RateLimitZone{{Name: "z", Key: "ip", Events: 10, WindowSec: 60}}}
		if err := db.UpdateHost(&h); err != nil {
			t.Fatal(err)
		}
	}
	gen.SetFeatures(func() (Features, bool) {
		return Features{GeoIP: true, Fail2Ban: true, CrowdSec: true, RateLimit: true, WAF: true, L4: true}, true
	})
	return gen
}

// guardedBlock is the Guarded host's site block.
func guardedBlock(t *testing.T, gen *Generator) string {
	t.Helper()
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	out = expandSnippets(out)
	i := strings.Index(out, "https://a.example.com, https://b.example.com {")
	if i < 0 {
		t.Fatalf("no Guarded host:\n%s", out)
	}
	j := strings.Index(out[i:], "\n}\n")
	return out[i : i+j]
}

// assertOrder checks each marker appears in block, in the given order.
func assertOrder(t *testing.T, block string, markers ...string) {
	t.Helper()
	last, prev := -1, ""
	for _, m := range markers {
		k := strings.Index(block, m)
		if k < 0 {
			t.Fatalf("missing %q:\n%s", m, block)
		}
		if k < last {
			t.Fatalf("%q comes before %q:\n%s", m, prev, block)
		}
		last, prev = k, m
	}
}

// Blocking checks go from the most restrictive response (abort) to 403/404, then 429.
func TestBlockOrderBySeverity(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		edit  func(*models.ThreatSettings)
		acl   string
		order []string
	}{
		{"defaults", nil, "403", []string{
			"abort @cmddy_fail2ban\n", // fail2ban closes the connection by default
			"crowdsec @cmddy_crowdsec\n",
			"respond @cmddy_geoblock \"Forbidden\" 403",
			"respond @cmddy_not_lan \"Forbidden\" 403",
			"respond @cmddy_ip_blocked \"Forbidden\" 403",
			"respond @cmddy_acl_block \"Forbidden\" 403",
			"coraza_waf {",
			"rate_limit {",
		}},
		{"geoip and access list abort", func(ts *models.ThreatSettings) {
			ts.Fail2BanResponse, ts.GeoIPResponse = "403", "abort"
		}, "abort", []string{
			"abort @cmddy_geoblock\n",
			"abort @cmddy_acl_block\n",
			"respond @cmddy_fail2ban \"Forbidden\" 403",
			"crowdsec @cmddy_crowdsec\n",
			"respond @cmddy_not_lan \"Forbidden\" 403",
			"coraza_waf {",
			"rate_limit {",
		}},
		{"crowdsec abort, access list 404", func(ts *models.ThreatSettings) {
			ts.Fail2BanResponse, ts.CrowdSecResponse = "403", "abort"
		}, "404", []string{
			"crowdsec @cmddy_crowdsec\n",
			"respond @cmddy_fail2ban \"Forbidden\" 403",
			"respond @cmddy_geoblock \"Forbidden\" 403",
			"respond @cmddy_acl_block \"Not Found\" 404",
			"coraza_waf {",
			"rate_limit {",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assertOrder(t, guardedBlock(t, blockOrderScenario(t, c.edit, c.acl)), c.order...)
		})
	}
}

// A route with its own access control keeps the same order, inside a route block so
// Caddy does not re-sort the directives of the handle block.
func TestBlockOrderInRoute(t *testing.T) {
	t.Parallel()
	gen := blockOrderScenario(t, func(ts *models.ThreatSettings) { ts.GeoIPResponse = "abort" }, "403")
	hosts, _ := gen.db.ListHosts()
	for _, h := range hosts {
		if h.Name != "Guarded" {
			continue
		}
		if _, err := gen.db.CreateRoute(&models.Route{HostID: h.ID, PathMatcher: "/admin/*", Type: models.RouteTypeInherit, AccessOverride: true,
			Access: models.RouteAccess{LANOnly: true, RateLimit: models.HostRateLimit{Mode: "custom",
				Zones: []models.RateLimitZone{{Name: "r", Key: "ip", Events: 5, WindowSec: 60}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	block := guardedBlock(t, gen)
	i := strings.Index(block, "handle /admin/* {")
	if i < 0 {
		t.Fatalf("no admin route:\n%s", block)
	}
	admin := block[i : i+strings.Index(block[i:], "\n\t\t}\n")]
	if !strings.HasPrefix(strings.TrimSpace(strings.SplitN(admin, "\n", 2)[1]), "route {") {
		t.Errorf("route access rules not wrapped in a route block:\n%s", admin)
	}
	assertOrder(t, admin, "respond @cmddy_not_lan", "rate_limit {")
	// The host's own rules, for requests no route takes, are ordered too.
	k := strings.LastIndex(block, "handle {")
	if k < 0 {
		t.Fatalf("no root handler:\n%s", block)
	}
	assertOrder(t, block[k:], "route {", "abort @cmddy_fail2ban_root", "abort @cmddy_geoblock_root", "respond @cmddy_not_lan_root", "rate_limit {")
}

func TestBlockTier(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]int{"abort": tierAbort, "403": tierDeny, "404": tierDeny, "": tierDeny} {
		if got := blockTier(in); got != want {
			t.Errorf("blockTier(%q) = %d, want %d", in, got, want)
		}
	}
}

// CheckOrder moves abort checks to the front and keeps rate limits last.
func TestCheckOrder(t *testing.T) {
	t.Parallel()
	gen := blockOrderScenario(t, func(ts *models.ThreatSettings) {
		ts.Fail2BanResponse, ts.GeoIPResponse = "403", "abort"
	}, "abort")
	var host *models.Host
	hosts, _ := gen.db.ListHosts()
	for i := range hosts {
		if hosts[i].Name == "Guarded" {
			host = &hosts[i]
		}
	}
	if host == nil {
		t.Fatal("no Guarded host")
	}
	got := strings.Join(gen.CheckOrder(host), " ")
	if want := "geoip acl fail2ban crowdsec lan ip waf ratelimit"; got != want {
		t.Errorf("CheckOrder = %q, want %q", got, want)
	}
}
