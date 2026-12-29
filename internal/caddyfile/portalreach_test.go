package caddyfile

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestSharedDomain(t *testing.T) {
	for _, c := range []struct {
		portal string
		names  []string
		want   string
	}{
		{"portal.example.com", []string{"example.com"}, "example.com"},
		{"auth.example.com", []string{"app.example.com", "other.org"}, "example.com"},
		{"auth.home.example.com", []string{"app.home.example.com"}, "home.example.com"},
		{"auth.home.example.com", []string{"app.home.example.com", "www.example.com"}, "example.com"},
		{"example.com", []string{"app.example.com"}, "example.com"},
		{"auth.example.com", []string{"*.example.com"}, "example.com"},
		{"auth.example.co.uk", []string{"app.example.co.uk"}, "example.co.uk"},
		{"auth.co.uk", []string{"app.co.uk"}, ""}, // browsers refuse a cookie for co.uk
		{"auth.example.com", []string{"app.example.org"}, ""},
		{"auth.example.com", []string{"auth.example.com"}, ""},
		{"auth.example.com", nil, ""},
		{"192.168.1.2", []string{"192.168.1.3"}, ""},
	} {
		if got := sharedDomain(c.portal, c.names); got != c.want {
			t.Errorf("sharedDomain(%q, %q) = %q, want %q", c.portal, c.names, got, c.want)
		}
	}
}

// A portal trusts exactly the hostnames that sign in with it and that its cookie reaches.
func TestPortalSendsVisitorsBack(t *testing.T) {
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	portal := models.SecurityPortal{ID: 1, Name: "Main", Hostname: "portal.example.com", SigningKey: "0123456789abcdef0123456789abcdef", LocalStore: true}
	save := func(p models.SecurityPortal) models.SecurityConfig {
		t.Helper()
		sc := models.SecurityConfig{Portals: []models.SecurityPortal{p}, Policies: []models.SecurityPolicy{{ID: 1, Name: "Users", PortalID: 1}}}
		if err := db.SaveSecurityConfig(sc); err != nil {
			t.Fatal(err)
		}
		return sc
	}
	mk := func(h models.Host) int64 {
		t.Helper()
		h.Type, h.Port443, h.DestHost, h.DestPort = "reverse_proxy", true, "127.0.0.1", "3000"
		id, err := db.CreateHost(&h)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mk(models.Host{Name: "Apex", Hostnames: "example.com, *.apps.example.com", Enabled: true, CustomPorts: "8443", SecurityPolicyID: i64(1)})
	mk(models.Host{Name: "Elsewhere", Hostnames: "app.example.org", Enabled: true, SecurityPolicyID: i64(1)})
	mk(models.Host{Name: "Open", Hostnames: "open.example.com", Enabled: true})
	mk(models.Host{Name: "Disabled", Hostnames: "off.example.com", SecurityPolicyID: i64(1)})
	routed := mk(models.Host{Name: "Route only", Hostnames: "route.example.com", Enabled: true})
	if _, err := db.CreateRoute(&models.Route{HostID: routed, PathMatcher: "/admin/*", Type: "reverse_proxy", DestHost: "127.0.0.1", DestPort: "3001",
		AccessOverride: true, Access: models.RouteAccess{SecurityPolicyID: i64(1)}}); err != nil {
		t.Fatal(err)
	}

	sc := save(portal)
	g := New(db, tmp)
	r := g.PortalReach(sc, portal)
	slices.Sort(r.trusted)
	want := []string{"exact example.com", "exact example.com:8443", "exact route.example.com", "suffix .apps.example.com", "suffix .apps.example.com:8443"}
	if r.CookieDomain != "example.com" || !slices.Equal(r.trusted, want) || !slices.Equal(r.Unreachable, []string{"app.example.org"}) {
		t.Errorf("reach = %+v, want trusted %q", r, want)
	}
	out, err := g.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"\t\t\tcookie domain example.com\n", "\t\t\ttrust login redirect uri domain exact example.com path prefix /\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}

	// A cookie domain in the extra lines is not written a second time.
	portal.Extra = "cookie domain example.com"
	save(portal)
	if out, err = g.Render(); err != nil || strings.Count(out, "cookie domain ") != 1 {
		t.Errorf("cookie domain not written once (%v):\n%s", err, out)
	}

	// A cookie domain the portal is not on reaches nothing.
	portal.Extra, portal.CookieDomain = "", "apps.example.com"
	if r := g.PortalReach(save(portal), portal); len(r.trusted) != 0 || len(r.Unreachable) != 4 {
		t.Errorf("reach with a wrong cookie domain = %+v", r)
	}
}
