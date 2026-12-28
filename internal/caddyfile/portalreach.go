package caddyfile

import (
	"net"
	"slices"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/Cerothen/CMDdy/internal/models"
)

// PortalReach says which protected hostnames a sign-in portal's cookie reaches.
type PortalReach struct {
	CookieDomain string   `json:"cookie_domain"` // "" = the portal's own hostname only
	Unreachable  []string `json:"unreachable"`   // protected hostnames the cookie never gets to

	trusted []string // `trust login redirect uri` domain matchers, such as "exact app.example.com"
}

// PortalReach works out a portal's cookie domain and where it may send visitors back to.
// Hostnames the cookie does not reach are never trusted: the visitor would be sent back
// and forth between the host and the portal without end.
func (g *Generator) PortalReach(sc models.SecurityConfig, p models.SecurityPortal) PortalReach {
	portal := cookieHost(p.Hostname)
	type site struct{ name, port string }
	var sites []site
	ports := map[site][]string{}
	hp, sp := g.mainPorts(nil)
	hosts, _ := g.db.ListHosts()
	for i := range hosts {
		h := &hosts[i]
		if !h.Enabled || h.Type == "l4" || !g.usesPortal(sc, h, p.ID) {
			continue
		}
		for _, n := range siteNames(h) {
			n, _, _ = strings.Cut(n, "/")
			port := ""
			if host, pt, err := net.SplitHostPort(n); err == nil {
				n, port = host, pt
			}
			if n = cookieHost(n); n == "" || strings.Contains(n, "{") {
				continue
			}
			s := site{n, port}
			if _, ok := ports[s]; !ok {
				sites = append(sites, s)
			}
			// Browsers leave the port out for 80 and 443, also when a router forwards them.
			ports[s] = append(ports[s], port)
			if port == "" {
				for _, x := range append([]string{hp, sp}, customPortNumbers(h)...) {
					if x != "80" && x != "443" {
						ports[s] = append(ports[s], x)
					}
				}
			}
		}
	}

	r := PortalReach{CookieDomain: cookieHost(strings.TrimPrefix(explicitCookieDomain(p), ".")), Unreachable: []string{}}
	if r.CookieDomain == "" {
		names := make([]string, len(sites))
		for i, s := range sites {
			names[i] = s.name
		}
		r.CookieDomain = sharedDomain(portal, names)
	}
	for _, s := range sites {
		if s.name != portal && (!underDomain(portal, r.CookieDomain) || !underDomain(strings.TrimPrefix(s.name, "*."), r.CookieDomain)) {
			if !slices.Contains(r.Unreachable, s.name) {
				r.Unreachable = append(r.Unreachable, s.name)
			}
			continue
		}
		match := "exact " + s.name
		if rest, ok := strings.CutPrefix(s.name, "*"); ok {
			match = "suffix " + rest
		}
		for _, port := range ports[s] {
			m := match
			if port != "" {
				m += ":" + port
			}
			if !slices.Contains(r.trusted, m) {
				r.trusted = append(r.trusted, m)
			}
		}
	}
	return r
}

// usesPortal reports whether a host, or a route with its own access control, signs in at a portal.
func (g *Generator) usesPortal(sc models.SecurityConfig, h *models.Host, portalID int64) bool {
	uses := func(id *int64) bool {
		if id == nil {
			return false
		}
		pol := sc.Policy(*id)
		return pol != nil && pol.PortalID == portalID
	}
	if uses(h.SecurityPolicyID) {
		return true
	}
	for _, r := range g.db.RoutesOverriding(h.ID) {
		if r.OwnAccess() && uses(r.Access.SecurityPolicyID) {
			return true
		}
	}
	return false
}

// explicitCookieDomain is the cookie domain set for a portal, in its field or its extra lines.
func explicitCookieDomain(p models.SecurityPortal) string {
	if d := strings.TrimSpace(p.CookieDomain); d != "" {
		return d
	}
	for _, l := range strings.Split(p.Extra, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == "cookie" && f[1] == "domain" {
			return strings.Trim(f[2], `"`)
		}
	}
	return ""
}

// cookieHost writes a hostname the way browsers send it.
func cookieHost(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if a, err := idna.ToASCII(name); err == nil {
		return a
	}
	return name
}

func underDomain(name, domain string) bool {
	return domain != "" && (name == domain || strings.HasSuffix(name, "."+domain))
}

// sharedDomain is the narrowest domain that covers the portal and every name on the same
// registrable domain, or "" when the portal shares its sign-in with no other hostname.
// Browsers refuse cookies for public suffixes such as co.uk, so names that only have one
// of those in common are left out.
func sharedDomain(portal string, names []string) string {
	registrable := func(n string) string {
		if net.ParseIP(n) != nil {
			return ""
		}
		d, err := publicsuffix.EffectiveTLDPlusOne(n)
		if err != nil {
			return ""
		}
		return d
	}
	site := registrable(portal)
	if site == "" {
		return ""
	}
	shared, found := portal, false
	for _, n := range names {
		bare := strings.TrimPrefix(n, "*.")
		if n == portal || registrable(bare) != site {
			continue
		}
		found = true
		for !underDomain(bare, shared) {
			_, shared, _ = strings.Cut(shared, ".")
		}
	}
	if !found {
		return ""
	}
	return shared
}
