package caddyfile

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// WildcardDomainOf returns the base domain of a wildcard certificate that covers
// hostname (one label below the base), e.g. app.example.com -> example.com.
func WildcardDomainOf(hostname string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, ":/"); i >= 0 {
		h = h[:i]
	}
	dot := strings.Index(h, ".")
	if dot <= 0 || strings.HasPrefix(h, "*") {
		return ""
	}
	return h[dot+1:]
}

// NormalizeWildcardDomain turns "*.example.com", "example.com." etc. into "example.com".
func NormalizeWildcardDomain(d string) (string, error) {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	if d == "" || !strings.Contains(d, ".") {
		return "", fmt.Errorf("enter a domain such as example.com (the certificate will be *.example.com)")
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("invalid domain %q", d)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("invalid character %q in domain", c)
			}
		}
	}
	return d, nil
}

type wildcardPlan struct {
	active   []wildcardEntry
	warnings []string
}

// wildcardEntry is a wildcard certificate to generate. With its own DNS-01 provider
// (not the default acme_dns) its site block gets a tls { dns ... } line.
type wildcardEntry struct {
	models.WildcardCert
	ownDNS string // formatted dns line(s), "" = the global acme_dns
	apex   bool   // also obtain the bare domain (example.com), which no host or portal uses
}

// planWildcards decides which wildcard certificate site blocks can be generated. taken
// holds other site names already written (sign-in portals).
func (g *Generator) planWildcards(tc *models.TLSConfig, httpHosts []models.Host, taken map[string]bool) wildcardPlan {
	var plan wildcardPlan
	list, err := g.db.ListWildcardCerts()
	if err != nil {
		return plan
	}
	used := map[string]bool{}
	for n := range taken {
		used[strings.ToLower(n)] = true
	}
	for i := range httpHosts {
		for _, n := range siteNames(&httpHosts[i]) {
			used[strings.ToLower(n)] = true
		}
	}
	for _, w := range list {
		if !w.Enabled {
			continue
		}
		provider, creds, own := g.wildcardDNS(w, tc)
		switch {
		case provider == "":
			plan.warnings = append(plan.warnings, fmt.Sprintf("# WARNING: wildcard certificate *.%s needs a DNS-01 provider (TLS page); skipped", w.Domain))
		case !g.feat().hasDNS(provider):
			g.noteMissing("dns:"+strings.ToLower(provider), "TLS & DNS-01 > Wildcard *."+w.Domain)
			plan.warnings = append(plan.warnings, fmt.Sprintf("# WARNING: wildcard certificate *.%s skipped: DNS provider %s is not in this Caddy build", w.Domain, sanitizeComment(provider)))
		case own && !tc.PublicACME():
			plan.warnings = append(plan.warnings, fmt.Sprintf("# WARNING: wildcard certificate *.%s skipped: public certificates are off (set an ACME email on the TLS page)", w.Domain))
		case used["*."+w.Domain]:
			plan.warnings = append(plan.warnings, fmt.Sprintf("# NOTE: *.%s is already a host's hostname, so that host's block provides the wildcard certificate", w.Domain))
		default:
			// *.example.com doesn't match example.com itself: the same block obtains the bare
			// domain too (its own certificate, same DNS-01 provider) unless a host serves it.
			e := wildcardEntry{WildcardCert: w, apex: !used[w.Domain]}
			if own {
				e.ownDNS = formatTLSDNS(provider, creds)
			}
			plan.active = append(plan.active, e)
		}
	}
	return plan
}

// writeWildcardSites emits one site block per wildcard certificate. Caddy 2.10+ then
// serves every host that is a direct subdomain with this certificate instead of
// obtaining one per host. Subdomains without their own host fall through to this block
// and get a 404 (or a dropped connection). The bare domain is added to the block when no
// host serves it, so example.com gets a certificate along with *.example.com.
func (g *Generator) writeWildcardSites(buf *strings.Builder, plan wildcardPlan, gs *models.GlobalSettings) {
	for _, w := range plan.warnings {
		buf.WriteString(w + "\n\n")
	}
	for _, w := range plan.active {
		addr := "*." + w.Domain
		if w.apex {
			addr += ", " + w.Domain
			buf.WriteString(fmt.Sprintf("# Wildcard certificate for *.%s and %s (DNS-01). Hosts under %s reuse it.\n", w.Domain, w.Domain, w.Domain))
		} else {
			buf.WriteString(fmt.Sprintf("# Wildcard certificate for *.%s (DNS-01). Hosts under %s reuse it.\n", w.Domain, w.Domain))
		}
		if n := strings.TrimSpace(w.Notes); n != "" {
			for _, l := range strings.Split(n, "\n") {
				buf.WriteString("#   " + sanitizeComment(l) + "\n")
			}
		}
		buf.WriteString(addr + " {\n")
		if w.ownDNS != "" {
			buf.WriteString("\ttls {\n" + w.ownDNS + "\n\t}\n")
		}
		// Names under the wildcard that no host uses get the global checks and the unknown hosts response.
		g.writeCatchAllBody(buf, gs)
		buf.WriteString("}\n\n")
	}
}

// wildcardDNS returns the DNS-01 provider a wildcard uses; own is true when it isn't the
// default one, which Caddy's global acme_dns already covers.
func (g *Generator) wildcardDNS(w models.WildcardCert, tc *models.TLSConfig) (provider, creds string, own bool) {
	if w.DNSProviderID > 0 && w.DNSProviderID != tcDefaultID(tc) {
		if p, err := g.db.GetDNSProviderConfig(w.DNSProviderID); err == nil && p != nil {
			return p.Provider, p.Credentials, true
		}
	}
	if tc != nil {
		return strings.TrimSpace(tc.DNSProvider), tc.DNSCredentials, false
	}
	return "", "", false
}

// customTLSRe finds a tls directive in a host's custom configuration.
var customTLSRe = regexp.MustCompile(`(?m)^\s*tls\b`)

// hostDNSLines returns the dns subdirective for a host that gets its own certificate for a
// name in a wildcard's domain which the wildcard itself doesn't cover: the bare domain, a
// deeper subdomain or the *.domain name. Names outside every wildcard's domain keep the
// global ACME settings, so a host that mixes both gets a note instead.
func (g *Generator) hostDNSLines(host *models.Host, tc *models.TLSConfig) []string {
	if !tc.PublicACME() || customTLSRe.MatchString(host.CustomConfig) {
		return nil
	}
	list, err := g.db.ListWildcardCerts()
	if err != nil {
		return nil
	}
	dns, needed, outside := "", false, false
	for _, n := range siteNames(host) {
		n = strings.ToLower(n)
		if i := strings.IndexAny(n, ":/"); i >= 0 {
			n = n[:i]
		}
		var best *models.WildcardCert // the most specific domain that holds the name
		for i := range list {
			w := &list[i]
			if w.Enabled && (n == w.Domain || strings.HasSuffix(n, "."+w.Domain)) && (best == nil || len(w.Domain) > len(best.Domain)) {
				best = w
			}
		}
		if best == nil {
			outside = true
			continue
		}
		provider, creds, own := g.wildcardDNS(*best, tc)
		if !own || !g.feat().hasDNS(provider) {
			outside = true
			continue
		}
		block := formatTLSDNS(provider, creds)
		if dns != "" && dns != block {
			outside = true
			continue
		}
		dns = block
		needed = needed || WildcardDomainOf(n) != best.Domain
	}
	if !needed || dns == "" {
		return nil
	}
	if outside {
		return []string{"# NOTE: this host's names don't share one DNS-01 provider, so they use the global ACME settings; split them into separate hosts to use a wildcard's provider"}
	}
	lines := strings.Split(dns, "\n")
	for i := range lines {
		lines[i] = strings.TrimPrefix(lines[i], "\t\t")
	}
	return lines
}

func tcDefaultID(tc *models.TLSConfig) int64 {
	if tc == nil {
		return 0
	}
	return tc.DNSProviderID
}

// formatTLSDNS renders a provider as the dns subdirective of a tls block (two tabs in).
func formatTLSDNS(provider, credsJSON string) string {
	block := formatACMEDNS(provider, credsJSON)
	if block == "" {
		return ""
	}
	block = strings.Replace(block, "\tacme_dns ", "\t\tdns ", 1)
	lines := strings.Split(block, "\n")
	for i := 1; i < len(lines); i++ {
		lines[i] = "\t" + lines[i]
	}
	return strings.Join(lines, "\n")
}
