package caddyfile

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Cerothen/CMDdy/internal/blocklist"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Features says which optional Caddy modules the running binary has. The generator only
// writes a plugin's directives when its module is present, so a stock Caddy build always
// gets a configuration it can load.
type Features struct {
	Security   bool // github.com/greenpau/caddy-security
	RateLimit  bool // github.com/mholt/caddy-ratelimit
	RemoteHost bool // github.com/muety/caddy-remote-host
	Fail2Ban   bool // github.com/Javex/caddy-fail2ban
	CrowdSec   bool // github.com/hslatman/caddy-crowdsec-bouncer/http
	CrowdSecL4 bool // github.com/hslatman/caddy-crowdsec-bouncer/layer4
	AppSec     bool // github.com/hslatman/caddy-crowdsec-bouncer/appsec
	GeoIP      bool // github.com/porech/caddy-maxmind-geolocation
	L4         bool // github.com/mholt/caddy-l4
	WAF        bool // github.com/corazawaf/coraza-caddy/v2
	// ClientRevocation checks client certificates against CMDdy's revocation list (github.com/gr33nbl00d/caddy-revocation-validator).
	ClientRevocation bool
	// NamedRoutes is Caddy's own invoke handler (http.handlers.invoke). Builds that lack it are
	// older than named routes and get snippets instead.
	NamedRoutes bool
	// DNS lists the dns.providers.* modules; nil means unknown (assume present).
	DNS map[string]bool
}

// AllFeatures is used when the Caddy binary could not be inspected.
func AllFeatures() Features {
	return Features{Security: true, RateLimit: true, RemoteHost: true, Fail2Ban: true, CrowdSec: true, CrowdSecL4: true, AppSec: true, GeoIP: true, L4: true, WAF: true, ClientRevocation: true, NamedRoutes: true}
}

func (f Features) hasDNS(provider string) bool {
	if f.DNS == nil {
		return true
	}
	return f.DNS[strings.ToLower(strings.TrimSpace(provider))]
}

// SetFeatures installs the module check. Without one every plugin is assumed present.
func (g *Generator) SetFeatures(fn func() (Features, bool)) { g.features = fn }

func (g *Generator) feat() Features {
	if g.features != nil {
		if f, ok := g.features(); ok {
			return f
		}
	}
	return AllFeatures()
}

// SecurityUsersFile is the caddy-security local identity store.
func (g *Generator) SecurityUsersFile() string {
	return filepath.Join(g.dataDir, "security", "users.json")
}

// readIPFiles reads IP list files given one path per line (paths may contain spaces).
func (g *Generator) readIPFiles(value string) (ips, missing []string) {
	for _, f := range strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p := g.resolveListPath(f)
		data, err := os.ReadFile(p)
		if err != nil {
			missing = append(missing, f)
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			// Only IP addresses and CIDR ranges are used: anything else in the file could
			// change the Caddyfile (or show a file that is not an IP list in the preview).
			for _, tok := range strings.Fields(strings.ReplaceAll(line, ",", " ")) {
				if isIPOrCIDR(tok) {
					ips = append(ips, tok)
				}
			}
		}
	}
	return ips, missing
}

func isIPOrCIDR(v string) bool {
	if net.ParseIP(v) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(v)
	return err == nil
}

// AccessListFiles returns every list file the host's access list reads (for change watching).
func (g *Generator) AccessListFiles(al *models.AccessList) []string {
	var out []string
	for _, r := range al.Rules {
		if r.Type == "url" {
			for _, u := range parseList(r.Value) {
				out = append(out, filepath.ToSlash(blocklist.FileFor(g.dataDir, u)))
			}
			continue
		}
		if r.Type != "file" {
			continue
		}
		for _, f := range strings.Split(r.Value, "\n") {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, g.resolveListPath(f))
			}
		}
	}
	return out
}

func denyDirective(action, matcher string) string {
	switch action {
	case "404":
		return "respond " + matcher + " \"Not Found\" 404"
	case "abort":
		return "abort " + matcher
	}
	return "respond " + matcher + " \"Forbidden\" 403"
}

// writeAccessList emits the host's IP access list: rules are checked top to bottom and the
// first one that matches decides (allow or deny); the list's default applies otherwise.
// The decision is kept in a request variable so allow and deny rules can be mixed freely.
func (g *Generator) writeAccessList(buf *strings.Builder, host *models.Host, indent string) {
	if host.AccessListID == nil || *host.AccessListID <= 0 {
		return
	}
	al, err := g.db.GetAccessList(*host.AccessListID)
	if err != nil {
		buf.WriteString(indent + "# WARNING: IP access list not found: deny everyone\n")
		buf.WriteString(indent + "respond \"Forbidden\" 403\n")
		return
	}
	if !sharedAccessList(al) {
		g.writeAccessListRules(buf, al, indent)
		return
	}
	verb := "import"
	if g.feat().NamedRoutes {
		verb = "invoke"
	}
	buf.WriteString(indent + verb + " " + accessListRoute(al.ID) + "\n")
}

// sharedAccessList reports whether a list is written once and shared by the hosts using it.
// Lists read from files or downloads can hold tens of thousands of addresses; written into
// every host, each copy would be loaded by Caddy on its own.
func sharedAccessList(al *models.AccessList) bool {
	for _, r := range al.Rules {
		if r.Type == "url" || r.Type == "file" {
			return true
		}
	}
	return false
}

// accessListRoute names the named route (or snippet) holding a shared access list.
func accessListRoute(id int64) string { return fmt.Sprintf("cmddy_acl_%d", id) }

// accessListDef defines a shared access list: a named route, which Caddy loads once for all
// hosts invoking it, or a snippet for Caddy builds without named routes.
func (g *Generator) accessListDef(id int64) string {
	al, err := g.db.GetAccessList(id)
	if err != nil {
		return ""
	}
	var b strings.Builder
	if g.feat().NamedRoutes {
		// The route block keeps the rules in the written order.
		b.WriteString("&(" + accessListRoute(id) + ") {\n\troute {\n")
		g.writeAccessListRules(&b, al, "\t\t")
		b.WriteString("\t}\n}\n")
	} else {
		b.WriteString("(" + accessListRoute(id) + ") {\n")
		g.writeAccessListRules(&b, al, "\t")
		b.WriteString("}\n")
	}
	return useErrorPages(b.String(), g.activeErrorPages())
}

func (g *Generator) writeAccessListRules(buf *strings.Builder, al *models.AccessList, indent string) {
	f := g.feat()
	ipm := "remote_ip"
	if al.UseClientIP {
		ipm = "client_ip"
	}
	const v = "cmddy_acl"
	in2 := indent + "\t"
	fmt.Fprintf(buf, "%s# IP access list %q: first matching rule wins (default: %s)\n", indent, sanitizeComment(al.Name), al.DefaultAction)
	buf.WriteString(indent + "vars " + v + " none\n")
	for i, r := range al.Rules {
		n := i + 1
		var cond string
		switch r.Type {
		case "any":
			cond = ""
		case "lan":
			cond = ipm + " " + g.lanRanges()
		case "ip":
			cond = ipm + " " + strings.Join(parseList(r.Value), " ")
		case "file":
			ips, missing := g.readIPFiles(r.Value)
			for _, m := range missing {
				fmt.Fprintf(buf, "%s# WARNING: rule %d list file not found: %s\n", indent, n, sanitizeComment(m))
			}
			if len(ips) == 0 {
				fmt.Fprintf(buf, "%s# rule %d skipped: its list files have no addresses\n", indent, n)
				continue
			}
			cond = ipm + " " + strings.Join(ips, " ")
		case "url":
			// Downloaded lists are read from their local copy (see internal/blocklist).
			var files []string
			for _, u := range parseList(r.Value) {
				files = append(files, blocklist.FileFor(g.dataDir, u))
			}
			ips, missing := g.readIPFiles(strings.Join(files, "\n"))
			if len(missing) > 0 {
				fmt.Fprintf(buf, "%s# WARNING: rule %d: %d list URL(s) not downloaded yet\n", indent, n, len(missing))
			}
			if len(ips) == 0 {
				fmt.Fprintf(buf, "%s# rule %d skipped: its downloaded lists have no addresses yet\n", indent, n)
				continue
			}
			cond = ipm + " " + strings.Join(ips, " ")
		case "host":
			if !f.RemoteHost {
				g.noteMissing("remote_host", "Access Control > IP access list "+al.Name)
				fmt.Fprintf(buf, "%s# WARNING: rule %d (hostname) skipped: this Caddy build lacks caddy-remote-host\n", indent, n)
				continue
			}
			hosts := parseList(r.Value)
			if al.UseClientIP {
				cond = "remote_host forwarded " + strings.Join(hosts, " ")
			} else {
				cond = "remote_host " + strings.Join(hosts, " ")
			}
		default:
			continue
		}
		if r.Comment != "" {
			fmt.Fprintf(buf, "%s# rule %d: %s %s\n", indent, n, r.Action, sanitizeComment(r.Comment))
		}
		name := fmt.Sprintf("@cmddy_acl_r%d", n)
		buf.WriteString(indent + name + " {\n")
		buf.WriteString(in2 + "vars " + v + " none\n")
		if cond != "" {
			buf.WriteString(in2 + cond + "\n")
		}
		buf.WriteString(indent + "}\n")
		fmt.Fprintf(buf, "%svars %s {\n%s%s %s\n%scc_acl_rule %d\n%s}\n", indent, name, in2, v, r.Action, in2, n, indent)
	}
	block := "deny"
	if al.DefaultAction == "deny" {
		block = "deny none"
	}
	buf.WriteString(indent + "@cmddy_acl_block vars " + v + " " + block + "\n")
	buf.WriteString(indent + "log_append @cmddy_acl_block <cmddy_block acl\n")
	buf.WriteString(indent + "log_append @cmddy_acl_block <cmddy_rule {vars.cmddy_acl_rule}\n")
	buf.WriteString(indent + denyDirective(al.DenyAction, "@cmddy_acl_block") + "\n")
}

// ---------- rate limits ----------

func rateKey(k string) string {
	k = strings.TrimSpace(k)
	switch strings.ToLower(k) {
	case "", "ip":
		return "{remote_host}"
	case "client_ip":
		return "{client_ip}"
	case "host":
		return "{host}"
	case "path":
		return "{path}"
	case "global":
		return "static"
	}
	if strings.HasPrefix(strings.ToLower(k), "header:") {
		return "{http.request.header." + strings.TrimSpace(k[7:]) + "}"
	}
	return k
}

func zoneSlug(s string) string {
	s = nonSlugRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "_")
	s = strings.Trim(s, "_")
	if s == "" {
		s = "zone"
	}
	return s
}

// hostZones returns the zones that apply to a host, with their final (unique) names.
func hostZones(host *models.Host, rs models.RateLimitSettings) []models.RateLimitZone {
	var out []models.RateLimitZone
	mode := host.RateLimit.Mode
	useGlobal := mode == "global" || mode == "both" || (mode == "" && rs.ApplyToAll)
	useCustom := mode == "custom" || mode == "both"
	seen := map[string]bool{}
	add := func(z models.RateLimitZone, global bool) {
		if z.Events <= 0 || z.WindowSec <= 0 {
			return
		}
		name := fmt.Sprintf("cmddy_h%d_%s", host.ID, zoneSlug(z.Name))
		if global && z.Shared {
			name = "cmddy_g_" + zoneSlug(z.Name)
		} else if global {
			name = fmt.Sprintf("cmddy_h%d_g_%s", host.ID, zoneSlug(z.Name))
		}
		for seen[name] {
			name += "_x"
		}
		seen[name] = true
		z.Name = name
		out = append(out, z)
	}
	if useGlobal {
		for _, z := range rs.Zones {
			add(z, true)
		}
	}
	if useCustom {
		for _, z := range host.RateLimit.Zones {
			add(z, false)
		}
	}
	return out
}

func (g *Generator) writeRateLimit(buf *strings.Builder, host *models.Host, indent string) {
	if host.RateLimit.Mode == "off" {
		return
	}
	rs := g.db.GetRateLimitSettings()
	zones := hostZones(host, rs)
	if len(zones) == 0 {
		return
	}
	if !g.feat().RateLimit {
		g.noteMissing("ratelimit", hostLabel(host))
		buf.WriteString(indent + "# WARNING: rate limits skipped: this Caddy build lacks caddy-ratelimit\n")
		return
	}
	in2, in3, in4 := indent+"\t", indent+"\t\t", indent+"\t\t\t"
	buf.WriteString(indent + "# Rate limits (clients over the limit get 429 Too Many Requests)\n")
	buf.WriteString(indent + "rate_limit {\n")
	for _, z := range zones {
		buf.WriteString(in2 + "zone " + z.Name + " {\n")
		paths := parseList(z.Paths)
		methods := strings.Fields(strings.ToUpper(strings.ReplaceAll(z.Methods, ",", " ")))
		if len(paths) > 0 || len(methods) > 0 {
			buf.WriteString(in3 + "match {\n")
			if len(paths) > 0 {
				buf.WriteString(in4 + "path " + strings.Join(paths, " ") + "\n")
			}
			if len(methods) > 0 {
				buf.WriteString(in4 + "method " + strings.Join(methods, " ") + "\n")
			}
			buf.WriteString(in3 + "}\n")
		}
		key := rateKey(z.Key)
		if strings.ContainsAny(key, " \t\"") {
			key = strconvQuote(key)
		}
		buf.WriteString(in3 + "key " + key + "\n")
		fmt.Fprintf(buf, "%sevents %d\n%swindow %ds\n", in3, z.Events, in3, z.WindowSec)
		buf.WriteString(in2 + "}\n")
	}
	if rs.JitterPercent > 0 && rs.JitterPercent <= 100 {
		fmt.Fprintf(buf, "%sjitter %.2f\n", in2, float64(rs.JitterPercent)/100)
	}
	if rs.SweepIntervalSec > 0 {
		fmt.Fprintf(buf, "%ssweep_interval %ds\n", in2, rs.SweepIntervalSec)
	}
	buf.WriteString(indent + "}\n")
}

// ---------- caddy-security ----------

// SecurityPortalName / SecurityPolicyName are the names used in the Caddyfile.
func SecurityPortalName(id int64) string { return fmt.Sprintf("cmddy_portal_%d", id) }
func SecurityPolicyName(id int64) string { return fmt.Sprintf("cmddy_policy_%d", id) }

func idpName(portalID int64, p models.SecurityIdP) string {
	return fmt.Sprintf("cmddy_idp_%d_%s", portalID, zoneSlug(p.Name))
}

func idpRealm(p models.SecurityIdP) string {
	if r := strings.TrimSpace(p.Realm); r != "" {
		return zoneSlug(r)
	}
	if p.Driver != "" && p.Driver != "generic" {
		return zoneSlug(p.Driver)
	}
	return zoneSlug(p.Name)
}

// securityUsable reports whether a policy can be rendered (its portal exists and has a key).
func securityUsable(sc models.SecurityConfig, pol *models.SecurityPolicy) (*models.SecurityPortal, string) {
	if pol == nil {
		return nil, "policy not found"
	}
	p := sc.Portal(pol.PortalID)
	if p == nil {
		return nil, "its portal was deleted"
	}
	if strings.TrimSpace(p.SigningKey) == "" {
		return nil, "its portal has no signing key"
	}
	if strings.TrimSpace(p.Hostname) == "" {
		return nil, "its portal has no hostname"
	}
	return p, ""
}

func writeRawLines(buf *strings.Builder, raw, indent string) {
	for _, l := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			buf.WriteString(indent + strings.TrimRight(l, " \t") + "\n")
		}
	}
}

// writeSecurityGlobal renders the global `security { }` app block.
func (g *Generator) writeSecurityGlobal(sc models.SecurityConfig) string {
	if len(sc.Portals) == 0 && len(sc.Policies) == 0 && strings.TrimSpace(sc.Extra) == "" {
		return ""
	}
	if !g.feat().Security {
		g.noteMissing("security", "Access Control > Sign-in portals")
		return "\t# caddy-security portals and policies are configured but this Caddy build lacks caddy-security; skipped"
	}
	var b strings.Builder
	b.WriteString("\t# caddy-security (authentication portals and authorization policies)\n")
	b.WriteString("\tsecurity {\n")
	local := false
	for _, p := range sc.Portals {
		if p.LocalStore {
			local = true
		}
	}
	if local {
		users := g.SecurityUsersFile()
		_ = os.MkdirAll(filepath.Dir(users), 0o700)
		b.WriteString("\t\tlocal identity store cmddy_local {\n\t\t\trealm local\n\t\t\tpath " + quoteIfNeeded(filepath.ToSlash(users)) + "\n\t\t}\n")
	}
	for _, p := range sc.Portals {
		for _, idp := range p.Providers {
			if strings.TrimSpace(idp.ClientID) == "" {
				continue
			}
			drv := strings.TrimSpace(idp.Driver)
			if drv == "" {
				drv = "generic"
			}
			b.WriteString("\t\toauth identity provider " + idpName(p.ID, idp) + " {\n")
			b.WriteString("\t\t\trealm " + idpRealm(idp) + "\n")
			b.WriteString("\t\t\tdriver " + drv + "\n")
			if idp.DomainName != "" {
				b.WriteString("\t\t\tdomain_name " + quoteIfNeeded(idp.DomainName) + "\n")
			}
			b.WriteString("\t\t\tclient_id " + quoteIfNeeded(idp.ClientID) + "\n")
			b.WriteString("\t\t\tclient_secret " + quoteIfNeeded(idp.ClientSecret) + "\n")
			scopes := strings.Fields(strings.ReplaceAll(idp.Scopes, ",", " "))
			if len(scopes) == 0 && drv == "generic" {
				scopes = []string{"openid", "email", "profile"}
			}
			if len(scopes) > 0 {
				b.WriteString("\t\t\tscopes " + strings.Join(scopes, " ") + "\n")
			}
			if idp.MetadataURL != "" {
				b.WriteString("\t\t\tmetadata_url " + quoteIfNeeded(idp.MetadataURL) + "\n")
			} else if idp.BaseAuthURL != "" {
				b.WriteString("\t\t\tbase_auth_url " + quoteIfNeeded(idp.BaseAuthURL) + "\n")
			}
			writeRawLines(&b, idp.Extra, "\t\t\t")
			b.WriteString("\t\t}\n")
		}
	}
	for _, p := range sc.Portals {
		if strings.TrimSpace(p.SigningKey) == "" {
			b.WriteString(fmt.Sprintf("\t\t# portal %q skipped: no signing key\n", sanitizeComment(p.Name)))
			continue
		}
		b.WriteString(fmt.Sprintf("\t\t# portal %q\n", sanitizeComment(p.Name)))
		b.WriteString("\t\tauthentication portal " + SecurityPortalName(p.ID) + " {\n")
		life := p.TokenLifetimeSec
		if life <= 0 {
			life = 3600
		}
		fmt.Fprintf(&b, "\t\t\tcrypto default token lifetime %d\n", life)
		b.WriteString("\t\t\tcrypto key sign-verify " + p.SigningKey + "\n")
		if p.LocalStore {
			b.WriteString("\t\t\tenable identity store cmddy_local\n")
		}
		for _, idp := range p.Providers {
			if strings.TrimSpace(idp.ClientID) != "" {
				b.WriteString("\t\t\tenable identity provider " + idpName(p.ID, idp) + "\n")
			}
		}
		reach := g.PortalReach(sc, p)
		if cd := strings.TrimSpace(p.CookieDomain); cd != "" {
			b.WriteString("\t\t\tcookie domain " + cd + "\n")
		} else if reach.CookieDomain != "" && explicitCookieDomain(p) == "" {
			b.WriteString("\t\t\tcookie domain " + reach.CookieDomain + "\n")
		}
		for _, m := range reach.trusted {
			b.WriteString("\t\t\ttrust login redirect uri domain " + m + " path prefix /\n")
		}
		role := strings.TrimSpace(p.UserRole)
		if role == "" {
			role = "authp/user"
		}
		if p.LocalStore {
			b.WriteString("\t\t\ttransform user {\n\t\t\t\tmatch origin local\n\t\t\t\taction add role " + role + "\n\t\t\t}\n")
		}
		for _, idp := range p.Providers {
			if strings.TrimSpace(idp.ClientID) != "" {
				b.WriteString("\t\t\ttransform user {\n\t\t\t\tmatch realm " + idpRealm(idp) + "\n\t\t\t\taction add role " + role + "\n\t\t\t}\n")
			}
		}
		for _, e := range parseList(p.AdminEmails) {
			b.WriteString("\t\t\ttransform user {\n\t\t\t\tmatch email " + e + "\n\t\t\t\taction add role authp/admin\n\t\t\t}\n")
		}
		writeRawLines(&b, p.Extra, "\t\t\t")
		b.WriteString("\t\t}\n")
	}
	for i := range sc.Policies {
		pol := &sc.Policies[i]
		portal, why := securityUsable(sc, pol)
		if portal == nil {
			b.WriteString(fmt.Sprintf("\t\t# policy %q skipped: %s\n", sanitizeComment(pol.Name), why))
			continue
		}
		b.WriteString(fmt.Sprintf("\t\t# policy %q\n", sanitizeComment(pol.Name)))
		b.WriteString("\t\tauthorization policy " + SecurityPolicyName(pol.ID) + " {\n")
		b.WriteString("\t\t\tset auth url https://" + strings.TrimSpace(portal.Hostname) + "/\n")
		b.WriteString("\t\t\tcrypto key verify " + portal.SigningKey + "\n")
		roles := strings.Fields(strings.ReplaceAll(pol.AllowRoles, ",", " "))
		if len(roles) == 0 {
			roles = []string{"authp/admin", "authp/user"}
		}
		b.WriteString("\t\t\tallow roles " + strings.Join(roles, " ") + "\n")
		if pol.ValidateBearer {
			b.WriteString("\t\t\tvalidate bearer header\n")
		}
		if pol.InjectHeaders {
			b.WriteString("\t\t\tinject headers with claims\n")
		}
		writeRawLines(&b, pol.Extra, "\t\t\t")
		b.WriteString("\t\t}\n")
	}
	writeRawLines(&b, sc.Extra, "\t\t")
	b.WriteString("\t}")
	return b.String()
}

// writeSecurityPortalSites serves each portal's sign-in page on its hostname.
func (g *Generator) writeSecurityPortalSites(buf *strings.Builder, sc models.SecurityConfig, used map[string]bool) {
	if !g.feat().Security {
		return
	}
	ports := append([]models.SecurityPortal{}, sc.Portals...)
	sort.Slice(ports, func(i, j int) bool { return ports[i].ID < ports[j].ID })
	for _, p := range ports {
		if p.HostID != 0 {
			if h, err := g.db.GetHost(p.HostID); err == nil && h != nil && h.Type == models.HostTypePortal {
				continue // served by its host on Sites & Routes (when that host is enabled)
			}
		}
		hn := strings.ToLower(strings.TrimSpace(p.Hostname))
		if hn == "" || strings.TrimSpace(p.SigningKey) == "" {
			continue
		}
		if used[hn] {
			fmt.Fprintf(buf, "# caddy-security portal %q: %s is already used by a host or another portal, add `authenticate with %s` to that host instead\n\n",
				sanitizeComment(p.Name), hn, SecurityPortalName(p.ID))
			continue
		}
		used[hn] = true
		fmt.Fprintf(buf, "# caddy-security sign-in portal %q\n", sanitizeComment(p.Name))
		buf.WriteString(hn + " {\n\tlog\n\troute {\n\t\tauthenticate with " + SecurityPortalName(p.ID) + "\n\t}\n}\n\n")
	}
}

// writePortalHost serves the sign-in portal linked to a portal host.
func (g *Generator) writePortalHost(buf *strings.Builder, host *models.Host, indent string) {
	p := g.db.GetSecurityConfig().PortalOfHost(host.ID)
	switch {
	case p == nil:
		buf.WriteString(indent + "respond \"This sign-in portal no longer exists.\" 404\n")
	case !g.feat().Security:
		g.noteMissing("security", hostLabel(host))
		buf.WriteString(indent + "respond \"Sign-in is unavailable (caddy-security is not in this Caddy build)\" 503\n")
	case strings.TrimSpace(p.SigningKey) == "":
		buf.WriteString(indent + "respond \"This sign-in portal has no signing key.\" 503\n")
	default:
		fmt.Fprintf(buf, "%s# caddy-security sign-in portal %q\n", indent, sanitizeComment(p.Name))
		buf.WriteString(indent + "route {\n" + indent + "\tauthenticate with " + SecurityPortalName(p.ID) + "\n" + indent + "}\n")
	}
}

// writeSecurityAuth protects a host with a caddy-security authorization policy.
func (g *Generator) writeSecurityAuth(buf *strings.Builder, host *models.Host, indent string) {
	sc := g.db.GetSecurityConfig()
	pol := sc.Policy(*host.SecurityPolicyID)
	if !g.feat().Security {
		g.noteMissing("security", hostLabel(host))
		buf.WriteString(indent + "# caddy-security policy set but this Caddy build lacks caddy-security: deny everyone\n")
		buf.WriteString(indent + "respond \"Sign-in is unavailable (caddy-security is not in this Caddy build)\" 503\n")
		return
	}
	if _, why := securityUsable(sc, pol); why != "" {
		buf.WriteString(indent + "# caddy-security policy unusable (" + why + "): deny everyone\n")
		buf.WriteString(indent + "respond \"Unauthorized\" 401\n")
		return
	}
	fmt.Fprintf(buf, "%s# caddy-security policy %q\n", indent, sanitizeComment(pol.Name))
	buf.WriteString(indent + "log_append cmddy_auth security\n")
	if bypass := parseList(host.AuthBypassPaths); len(bypass) > 0 {
		m := fmt.Sprintf("@cmddy_sec_%d", host.ID)
		buf.WriteString(indent + m + " not path " + strings.Join(bypass, " ") + "\n")
		buf.WriteString(indent + "route " + m + " {\n" + indent + "\tauthorize with " + SecurityPolicyName(pol.ID) + "\n" + indent + "}\n")
		return
	}
	buf.WriteString(indent + "authorize with " + SecurityPolicyName(pol.ID) + "\n")
}
