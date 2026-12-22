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

// accessMatrixDB is a database with hosts with and without routes, each using a
// different kind of access control, plus the global settings gs.
func accessMatrixDB(t *testing.T, gs models.GlobalSettings) (*Generator, string) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ban := filepath.Join(tmp, "banned.txt")
	if err := os.WriteFile(ban, []byte("192.0.2.66\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if gs.Fail2BanFile == "" {
		gs.Fail2BanFile = ban
	}
	if err := db.SaveGlobalSettings(&gs); err != nil {
		t.Fatal(err)
	}
	fa, _ := db.CreateForwardAuth(&models.ForwardAuthProvider{Name: "Auth", URL: "http://127.0.0.1:9091", AuthPath: "/api/verify", TrustHeaders: "Remote-User"})
	acl, err := db.CreateAccessList(&models.AccessList{Name: "Office", DefaultAction: "deny", DenyAction: "403",
		Rules: []models.AccessRule{{Action: "allow", Type: "ip", Value: "10.0.0.0/8"}, {Action: "deny", Type: "lan"}}})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(h models.Host) int64 {
		h.Enabled, h.Type, h.Port80, h.Port443 = true, "reverse_proxy", true, true
		h.DestScheme, h.DestHost, h.DestPort = "http", "127.0.0.1", "3000"
		id, err := db.CreateHost(&h)
		if err != nil {
			t.Fatalf("%s: %v", h.Name, err)
		}
		return id
	}
	route := func(r models.Route) {
		r.Type, r.DestScheme, r.DestHost, r.DestPort = "reverse_proxy", "http", "127.0.0.1", "4000"
		if _, err := db.CreateRoute(&r); err != nil {
			t.Fatal(err)
		}
	}
	mk(models.Host{Name: "Plain", Hostnames: "plain.example.com"})
	r := mk(models.Host{Name: "Routes", Hostnames: "routes.example.com"})
	route(models.Route{HostID: r, PathMatcher: "/api/*", StripPrefix: "/api"})
	route(models.Route{HostID: r, PathMatcher: "/off/*", Disabled: true, SortOrder: 1})
	route(models.Route{HostID: r, PathMatcher: "/admin/*", SortOrder: 2, AccessOverride: true,
		Access: models.RouteAccess{ForwardAuthID: &fa, IPMatchType: "remote_ip", IPMatchValues: "10.0.0.0/8", Fail2BanEnabled: true}})
	route(models.Route{HostID: r, PathMatcher: "/waf/*", SortOrder: 3, WAF: models.WAFSettings{Mode: "block"}})
	inh := models.Route{HostID: r, PathMatcher: "/quiet/*", Type: models.RouteTypeInherit, SortOrder: 4,
		RequestLog: models.HostRequestLog{Mode: "custom", Categories: []string{"permitted"}}}
	if _, err := db.CreateRoute(&inh); err != nil {
		t.Fatal(err)
	}
	mk(models.Host{Name: "ForwardAuth", Hostnames: "fa.example.com", ForwardAuthID: &fa, AuthBypassPaths: "/public/*"})
	mk(models.Host{Name: "IPAllow", Hostnames: "ip.example.com", IPMatchType: "remote_ip", IPMatchValues: "192.0.2.0/24"})
	mk(models.Host{Name: "IPDeny", Hostnames: "ipdeny.example.com", IPMatchType: "remote_ip", IPMatchValues: "192.0.2.1", IPMatchNot: true})
	mk(models.Host{Name: "List", Hostnames: "list.example.com", AccessListID: &acl})
	mk(models.Host{Name: "Fail2ban", Hostnames: "f2b.example.com", Fail2BanMode: "on"})
	mk(models.Host{Name: "WAF", Hostnames: "waf.example.com", WAF: models.WAFSettings{Mode: "block", Paranoia: 2}})
	mk(models.Host{Name: "WAFDetect", Hostnames: "wafd.example.com", WAF: models.WAFSettings{Mode: "detect"}})
	mk(models.Host{Name: "Everything", Hostnames: "all.example.com", ForwardAuthID: &fa, LANOnly: true, Fail2BanMode: "on",
		AccessListID: &acl, WAF: models.WAFSettings{Mode: "block"}})
	return New(db, tmp, "http://localhost:2019"), tmp
}

// TestGlobalSettingsAndAccessMatrixCaddyValidate generates the access-control matrix under
// each global setting and has the prebuilt Caddy (with every plugin) validate it.
func TestGlobalSettingsAndAccessMatrixCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	for name, gs := range map[string]models.GlobalSettings{
		"defaults":         {},
		"force https":      {GlobalForceHTTPS: true},
		"unknown 404":      {UnknownHostAction: "404"},
		"unknown 444":      {UnknownHostAction: "444"},
		"unknown redirect": {UnknownHostAction: "redirect", UnknownHostRedirectURL: "https://example.com/"},
		"unknown html":     {UnknownHostAction: "html", UnknownHostHTML: "<h1>No such site</h1>"},
		"unknown page":     {UnknownHostAction: "page"},
		"custom ports":     {HTTPPort: 8080, HTTPSPort: 8443},
		"trusted proxies":  {TrustedProxies: "private_ranges\n203.0.113.0/24", HTTPPort: 8080, HTTPSPort: 8443},
		"ban engine":       {Threat: models.ThreatSettings{EngineEnabled: true, IgnoreLAN: true, IgnoreIPs: "203.0.113.9"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gen, _ := accessMatrixDB(t, gs)
			out, err := gen.Generate()
			if err != nil {
				t.Fatal(err)
			}
			res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
			if err != nil {
				t.Fatalf("caddy rejects it: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
			}
		})
	}
}

// TestTrustedProxies checks the trusted_proxies servers option and that only addresses
// are written.
func TestTrustedProxies(t *testing.T) {
	gen, _ := accessMatrixDB(t, models.GlobalSettings{TrustedProxies: "private_ranges\n203.0.113.0/24, 198.51.100.7\nbad}token",
		HTTPPort: 8080, HTTPSPort: 8443})
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	line := "trusted_proxies static private_ranges 203.0.113.0/24 198.51.100.7\n"
	if !strings.Contains(out, "\tservers {\n\t\t"+line+"\t}") {
		t.Errorf("catch-all servers block missing:\n%s", out)
	}
	if strings.Contains(out, "bad}token") {
		t.Errorf("invalid entry written")
	}
	gen, _ = accessMatrixDB(t, models.GlobalSettings{})
	if out, _ = gen.Render(); strings.Contains(out, "trusted_proxies static") {
		t.Errorf("no trusted proxies expected")
	}
}

// A shared port agent needs strict_sni_host, so a browser that reuses a connection for
// another CMDdy's hostname is told to open a new one.
func TestSharedAgentStrictSNI(t *testing.T) {
	gen, _ := accessMatrixDB(t, models.GlobalSettings{})
	if out, err := gen.Render(); err != nil || strings.Contains(out, "strict_sni_host") {
		t.Fatalf("written without a shared agent (%v)", err)
	}
	if err := gen.db.SaveWGInterface(models.WGInterface{PrivateKey: "p", PublicKey: "pub", Subnet: "10.9.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if _, err := gen.db.CreateWGAgent(models.WGAgent{Host: "vps", Kind: models.AgentShared, UDPPort: 51820, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := gen.db.GetTunnelSettings()
	s.Enabled, s.Client = true, models.TunnelWGAgent
	if err := gen.db.SaveTunnelSettingsQuiet(s); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	blocks := strings.Count(out, "\tservers {\n") + strings.Count(out, "\tservers :")
	if n := strings.Count(out, "\t\tstrict_sni_host on\n"); n == 0 || n != blocks {
		t.Errorf("strict_sni_host in %d of %d servers blocks:\n%s", n, blocks, out)
	}
}

// TestRouteRequestLogTag checks an inherit route with its own request history choice
// tags its requests for the request history.
func TestRouteRequestLogTag(t *testing.T) {
	gen, _ := accessMatrixDB(t, models.GlobalSettings{})
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(out, "handle /quiet/* {")
	if i < 0 || !strings.Contains(out[i:i+200], "log_append <cmddy_route ") {
		t.Errorf("inherit route not tagged:\n%s", out)
	}
	if strings.Count(out, "<cmddy_route ") != 1 {
		t.Errorf("only the route with its own choice should be tagged")
	}
}

// TestGeoIPResponse checks the country filter answers 403 by default and can close the connection.
func TestGeoIPResponse(t *testing.T) {
	gen, _ := accessMatrixDB(t, models.GlobalSettings{GeoIPMode: "blacklist", GeoIPCountries: "CN"})
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if out = expandSnippets(out); !strings.Contains(out, "respond @cmddy_geoblock \"Forbidden\" 403\n") || strings.Contains(out, "abort @cmddy_geoblock") {
		t.Fatalf("default GeoIP response should be 403")
	}
	ts := models.DefaultThreatSettings()
	ts.GeoIPResponse = "abort"
	if err := gen.db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	out, _ = gen.Render()
	if out = expandSnippets(out); !strings.Contains(out, "abort @cmddy_geoblock\n") || strings.Contains(out, "respond @cmddy_geoblock") {
		t.Errorf("GeoIP response abort not written:\n%s", out)
	}
}

// TestUnknownHostLogForScanner checks that the unknown-host catch-all is logged only while
// the ban engine counts requests to unknown hostnames.
func TestUnknownHostLogForScanner(t *testing.T) {
	block := func(ts models.ThreatSettings) string {
		tmp := t.TempDir()
		db, err := database.New(filepath.Join(tmp, "test.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if err := db.SaveGlobalSettings(&models.GlobalSettings{UnknownHostAction: "444"}); err != nil {
			t.Fatal(err)
		}
		if err := db.SaveThreatSettings(ts, false); err != nil {
			t.Fatal(err)
		}
		out, err := New(db, tmp, "http://localhost:2019").Render()
		if err != nil {
			t.Fatal(err)
		}
		i := strings.Index(out, "# Global fallback for requests to unknown hostnames")
		if i < 0 {
			t.Fatalf("no catch-all:\n%s", out)
		}
		return out[i:]
	}
	if b := block(models.DefaultThreatSettings()); !strings.Contains(b, " {\n\t# Access log so fail2ban scanner detection sees requests to unknown hostnames\n\tlog\n") {
		t.Errorf("catch-all not logged:\n%s", b)
	}
	off := models.DefaultThreatSettings()
	off.Scanner.UnknownHosts = 0
	if b := block(off); strings.Contains(b, "\tlog\n") {
		t.Errorf("catch-all logged with the unknown-host check off:\n%s", b)
	}
}
