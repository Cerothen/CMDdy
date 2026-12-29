package caddyfile

import (
	"sort"
	"strings"
	"sync"

	"github.com/Cerothen/CMDdy/internal/models"
)

// PluginModules names the Go module that provides each optional feature (what the
// Build Center adds to a custom Caddy build).
var PluginModules = map[string]string{
	"geoip":             "github.com/porech/caddy-maxmind-geolocation",
	"l4":                "github.com/mholt/caddy-l4",
	"fail2ban":          "github.com/Javex/caddy-fail2ban",
	"crowdsec":          "github.com/hslatman/caddy-crowdsec-bouncer/http",
	"crowdsec_l4":       "github.com/hslatman/caddy-crowdsec-bouncer/layer4",
	"appsec":            "github.com/hslatman/caddy-crowdsec-bouncer/appsec",
	"security":          "github.com/greenpau/caddy-security",
	"ratelimit":         "github.com/mholt/caddy-ratelimit",
	"remote_host":       "github.com/muety/caddy-remote-host",
	"waf":               "github.com/corazawaf/coraza-caddy/v2",
	"client_revocation": "github.com/gr33nbl00d/caddy-revocation-validator",
}

// FeatureNames are readable names of the optional features.
var FeatureNames = map[string]string{
	"geoip": "GeoIP country filter", "l4": "Layer 4 (TCP/UDP) hosts", "fail2ban": "fail2ban bans",
	"crowdsec": "CrowdSec bouncer", "crowdsec_l4": "CrowdSec for layer 4 hosts", "appsec": "CrowdSec AppSec", "security": "Sign-in portals (caddy-security)",
	"ratelimit": "Rate limits", "remote_host": "Hostname rules in IP access lists", "waf": "Web application firewall (Coraza)",
	"client_revocation": "Client certificates (revocation check)",
}

// MissingPlugin is a configured feature the selected Caddy build can't provide.
// The generator leaves it out of the Caddyfile (the settings themselves are kept).
type MissingPlugin struct {
	Feature string   `json:"feature"` // geoip, l4, ... or dns:<provider>
	Name    string   `json:"name"`
	Module  string   `json:"module"`
	UsedBy  []string `json:"used_by"`
}

type missingCollector struct {
	mu   sync.Mutex
	on   int
	seen map[string]map[string]bool
}

// noteMissing records that a feature was left out because its plugin is missing.
func (g *Generator) noteMissing(feature, where string) {
	c := &g.missing
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.on == 0 {
		return
	}
	if c.seen[feature] == nil {
		c.seen[feature] = map[string]bool{}
	}
	if where = strings.TrimSpace(where); where != "" {
		c.seen[feature][where] = true
	}
}

// MissingPlugins generates the configuration and lists the features it had to leave
// out because the selected Caddy build lacks their plugins.
func (g *Generator) MissingPlugins() []MissingPlugin {
	c := &g.missing
	c.mu.Lock()
	if c.on == 0 {
		c.seen = map[string]map[string]bool{}
	}
	c.on++
	c.mu.Unlock()
	_, _ = g.Generate()
	c.mu.Lock()
	c.on--
	seen := c.seen
	if c.on == 0 {
		c.seen = nil
	}
	c.mu.Unlock()

	out := []MissingPlugin{}
	for f, where := range seen {
		m := MissingPlugin{Feature: f, Name: FeatureNames[f], Module: PluginModules[f], UsedBy: []string{}}
		if p, ok := strings.CutPrefix(f, "dns:"); ok {
			m.Name = "DNS-01 provider " + p
			m.Module = models.DNSProviderModule(p)
		}
		for w := range where {
			m.UsedBy = append(m.UsedBy, w)
		}
		sort.Strings(m.UsedBy)
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Feature < out[j].Feature })
	return out
}

// MissingPluginsWith is MissingPlugins for a Caddy build with the given modules, such
// as a build that has not been made yet.
func (g *Generator) MissingPluginsWith(f Features) []MissingPlugin {
	alt := &Generator{db: g.db, dataDir: g.dataDir, adminAPI: g.adminAPI, defHTTP: g.defHTTP, defHTTPS: g.defHTTPS,
		protected: g.protected, askURL: g.askURL, features: func() (Features, bool) { return f, true }}
	return alt.MissingPlugins()
}

// FeaturesFromModules says which optional features a build made from these Go modules
// (module paths, "@version" allowed) provides.
func FeaturesFromModules(modules []string) Features {
	has := map[string]bool{}
	for _, m := range modules {
		path, _, _ := strings.Cut(strings.TrimSpace(m), "@")
		has[strings.ToLower(path)] = true
	}
	in := func(feature string) bool { return has[strings.ToLower(PluginModules[feature])] }
	f := Features{Security: in("security"), RateLimit: in("ratelimit"), RemoteHost: in("remote_host"), Fail2Ban: in("fail2ban"),
		CrowdSec: in("crowdsec"), CrowdSecL4: in("crowdsec_l4"), AppSec: in("appsec"), GeoIP: in("geoip"), L4: in("l4"), WAF: in("waf"),
		ClientRevocation: in("client_revocation"), DNS: map[string]bool{}}
	for _, p := range models.DNSProviders {
		if has[strings.ToLower(models.DNSProviderModule(p.ID))] {
			f.DNS[strings.ToLower(p.ID)] = true
		}
	}
	return f
}
