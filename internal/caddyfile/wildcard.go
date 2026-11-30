package caddyfile

import (
	"fmt"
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
	active   []models.WildcardCert
	warnings []string
}

// planWildcards decides which wildcard certificate site blocks can be generated.
func (g *Generator) planWildcards(tc *models.TLSConfig, httpHosts []models.Host) wildcardPlan {
	var plan wildcardPlan
	list, err := g.db.ListWildcardCerts()
	if err != nil {
		return plan
	}
	used := map[string]bool{}
	for i := range httpHosts {
		for _, n := range siteNames(&httpHosts[i]) {
			used[strings.ToLower(n)] = true
		}
	}
	for _, w := range list {
		if !w.Enabled {
			continue
		}
		switch {
		case tc == nil || strings.TrimSpace(tc.DNSProvider) == "":
			plan.warnings = append(plan.warnings, fmt.Sprintf("# WARNING: wildcard certificate *.%s needs a DNS-01 provider (TLS page); skipped", w.Domain))
		case !g.feat().hasDNS(tc.DNSProvider):
			g.noteMissing("dns:"+strings.ToLower(strings.TrimSpace(tc.DNSProvider)), "TLS & DNS-01 > Wildcard *."+w.Domain)
			plan.warnings = append(plan.warnings, fmt.Sprintf("# WARNING: wildcard certificate *.%s skipped: DNS provider %s is not in this Caddy build", w.Domain, sanitizeComment(tc.DNSProvider)))
		case used["*."+w.Domain]:
			plan.warnings = append(plan.warnings, fmt.Sprintf("# NOTE: *.%s is already a host's hostname, so that host's block provides the wildcard certificate", w.Domain))
		default:
			plan.active = append(plan.active, w)
		}
	}
	return plan
}

// writeWildcardSites emits one site block per wildcard certificate. Caddy 2.10+ then
// serves every host that is a direct subdomain with this certificate instead of
// obtaining one per host. Subdomains without their own host fall through to this block
// and get a 404 (or a dropped connection).
func (g *Generator) writeWildcardSites(buf *strings.Builder, plan wildcardPlan, gs *models.GlobalSettings) {
	for _, w := range plan.warnings {
		buf.WriteString(w + "\n\n")
	}
	for _, w := range plan.active {
		buf.WriteString(fmt.Sprintf("# Wildcard certificate for *.%s (DNS-01). Hosts under %s reuse it.\n", w.Domain, w.Domain))
		if n := strings.TrimSpace(w.Notes); n != "" {
			for _, l := range strings.Split(n, "\n") {
				buf.WriteString("#   " + sanitizeComment(l) + "\n")
			}
		}
		buf.WriteString("*." + w.Domain + " {\n")
		if gs != nil && gs.UnknownHostAction == "444" {
			buf.WriteString("\tabort\n")
		} else {
			buf.WriteString("\trespond \"Not found\" 404\n")
		}
		buf.WriteString("}\n\n")
	}
}
