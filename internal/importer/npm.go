package importer

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
	_ "modernc.org/sqlite" // read NPM's database.sqlite
)

// Nginx Proxy Manager keeps its hosts in data/database.sqlite (tables proxy_host,
// redirection_host, dead_host, stream, access_list*, certificate). The same objects come
// from its API (/api/nginx/proxy-hosts?expand=access_list,certificate etc.), so either
// the database file or that JSON is accepted.

type npmLocation struct {
	Path           string `json:"path"`
	ForwardScheme  string `json:"forward_scheme"`
	ForwardHost    string `json:"forward_host"`
	ForwardPort    any    `json:"forward_port"`
	AdvancedConfig string `json:"advanced_config"`
}

type npmAccessClient struct {
	Address   string `json:"address"`
	Directive string `json:"directive"` // allow | deny
}

type npmAccessAuth struct {
	Username string `json:"username"`
	Password string `json:"password"` // plain text in NPM's database; empty from the API
}

type npmAccessList struct {
	ID         any               `json:"id"`
	Name       string            `json:"name"`
	SatisfyAny any               `json:"satisfy_any"`
	PassAuth   any               `json:"pass_auth"`
	Clients    []npmAccessClient `json:"clients"`
	Items      []npmAccessAuth   `json:"items"`
}

type npmCert struct {
	ID          any            `json:"id"`
	Provider    string         `json:"provider"` // letsencrypt | other
	NiceName    string         `json:"nice_name"`
	DomainNames []string       `json:"domain_names"`
	Meta        map[string]any `json:"meta"`
}

type npmProxy struct {
	DomainNames    []string       `json:"domain_names"`
	ForwardScheme  string         `json:"forward_scheme"`
	ForwardHost    string         `json:"forward_host"`
	ForwardPort    any            `json:"forward_port"`
	CertificateID  any            `json:"certificate_id"`
	Certificate    *npmCert       `json:"certificate"`
	SSLForced      any            `json:"ssl_forced"`
	HSTSEnabled    any            `json:"hsts_enabled"`
	HSTSSubdomains any            `json:"hsts_subdomains"`
	HTTP2Support   any            `json:"http2_support"`
	CachingEnabled any            `json:"caching_enabled"`
	AllowWebsocket any            `json:"allow_websocket_upgrade"`
	BlockExploits  any            `json:"block_exploits"`
	AccessListID   any            `json:"access_list_id"`
	AccessList     *npmAccessList `json:"access_list"`
	Enabled        any            `json:"enabled"`
	AdvancedConfig string         `json:"advanced_config"`
	Locations      []npmLocation  `json:"locations"`
}

type npmRedirect struct {
	DomainNames       []string `json:"domain_names"`
	ForwardDomainName string   `json:"forward_domain_name"`
	ForwardScheme     string   `json:"forward_scheme"`
	ForwardHTTPCode   any      `json:"forward_http_code"`
	PreservePath      any      `json:"preserve_path"`
	CertificateID     any      `json:"certificate_id"`
	Certificate       *npmCert `json:"certificate"`
	SSLForced         any      `json:"ssl_forced"`
	HSTSEnabled       any      `json:"hsts_enabled"`
	BlockExploits     any      `json:"block_exploits"`
	Enabled           any      `json:"enabled"`
	AdvancedConfig    string   `json:"advanced_config"`
}

// npmDead is a "404 host": the names answer with a 404 page.
type npmDead struct {
	DomainNames    []string `json:"domain_names"`
	CertificateID  any      `json:"certificate_id"`
	Certificate    *npmCert `json:"certificate"`
	SSLForced      any      `json:"ssl_forced"`
	HSTSEnabled    any      `json:"hsts_enabled"`
	Enabled        any      `json:"enabled"`
	AdvancedConfig string   `json:"advanced_config"`
}

type npmStream struct {
	IncomingPort   any    `json:"incoming_port"`
	ForwardingHost string `json:"forwarding_host"`
	ForwardingPort any    `json:"forwarding_port"`
	TCPForwarding  any    `json:"tcp_forwarding"`
	UDPForwarding  any    `json:"udp_forwarding"`
	Enabled        any    `json:"enabled"`
}

type npmData struct {
	Proxy    []npmProxy      `json:"proxy_hosts"`
	Redirect []npmRedirect   `json:"redirection_hosts"`
	Dead     []npmDead       `json:"dead_hosts"`
	Stream   []npmStream     `json:"streams"`
	Access   []npmAccessList `json:"access_lists"`
	Certs    []npmCert       `json:"certificates"`
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int64:
		return x != 0
	case string:
		return x == "1" || strings.EqualFold(x, "true")
	}
	return false
}

func numStr(v any) string {
	switch x := v.(type) {
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case string:
		return x
	}
	return ""
}

// ParseNPM accepts NPM's database.sqlite file or JSON from its API: an array of proxy
// hosts, or an object {"proxy_hosts": [...], "redirection_hosts": [...], "dead_hosts":
// [...], "streams": [...], "access_lists": [...], "certificates": [...]}.
func ParseNPM(data []byte) ([]Candidate, []string, error) {
	var d npmData
	if bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
		var err error
		if d, err = readNPMSQLite(data); err != nil {
			return nil, nil, err
		}
	} else {
		trim := bytes.TrimSpace(data)
		switch {
		case bytes.HasPrefix(trim, []byte("[")):
			if err := json.Unmarshal(trim, &d.Proxy); err != nil {
				return nil, nil, fmt.Errorf("not Nginx Proxy Manager JSON: %w", err)
			}
		case bytes.HasPrefix(trim, []byte("{")):
			if err := json.Unmarshal(trim, &d); err != nil {
				return nil, nil, fmt.Errorf("not Nginx Proxy Manager JSON: %w", err)
			}
		default:
			return nil, nil, fmt.Errorf("upload NPM's data/database.sqlite, or paste the JSON from its API (/api/nginx/proxy-hosts?expand=access_list,certificate)")
		}
	}
	lists := map[string]*npmAccessList{}
	for i := range d.Access {
		lists[numStr(d.Access[i].ID)] = &d.Access[i]
	}
	certs := map[string]*npmCert{}
	for i := range d.Certs {
		certs[numStr(d.Certs[i].ID)] = &d.Certs[i]
	}
	certOf := func(id any, c *npmCert) *npmCert {
		if c != nil {
			return c
		}
		return certs[numStr(id)]
	}
	var out []Candidate
	var warnings []string
	for _, p := range d.Proxy {
		if p.AccessList == nil {
			p.AccessList = lists[numStr(p.AccessListID)]
		}
		p.Certificate = certOf(p.CertificateID, p.Certificate)
		out = append(out, convertNPMProxy(p))
	}
	for _, r := range d.Redirect {
		r.Certificate = certOf(r.CertificateID, r.Certificate)
		out = append(out, convertNPMRedirect(r))
	}
	for _, x := range d.Dead {
		x.Certificate = certOf(x.CertificateID, x.Certificate)
		out = append(out, convertNPMDead(x))
	}
	for _, s := range d.Stream {
		out = append(out, convertNPMStream(s)...)
	}
	if len(out) == 0 {
		warnings = append(warnings, "No proxy hosts, redirections, 404 hosts or streams were found.")
	}
	for _, c := range d.Certs {
		if c.Provider == "other" {
			warnings = append(warnings, fmt.Sprintf("NPM custom certificate %q (%s) is not copied: upload its files to the server and pick them on the host's Certificates & TLS tab (Custom files).", c.NiceName, strings.Join(c.DomainNames, ", ")))
		}
	}
	return out, warnings, nil
}

func hasCert(id any) bool { return numStr(id) != "" && numStr(id) != "0" }

// npmTLS sets the host's ports and certificate mode from NPM's SSL settings.
func npmTLS(h *models.Host, c *Candidate, certID any, cert *npmCert, forced, hsts bool) {
	if !hasCert(certID) {
		h.Port80, h.Port443, h.TLSMode = true, false, "off"
		return
	}
	h.Port80, h.Port443, h.TLSMode, h.ForceHTTPS, h.HSTSEnabled = true, true, "global", forced, hsts
	if cert == nil {
		c.Notes = append(c.Notes, "NPM's certificate isn't copied: Caddy gets its own once DNS points here.")
		return
	}
	switch cert.Provider {
	case "other":
		c.Notes = append(c.Notes, fmt.Sprintf("Used the custom certificate %q in NPM: upload its files and set Certificates & TLS > Custom files on this host, or let Caddy get its own.", cert.NiceName))
	default:
		note := "NPM's Let's Encrypt certificate isn't copied: Caddy gets its own once DNS points here."
		if truthy(cert.Meta["dns_challenge"]) {
			prov, _ := cert.Meta["dns_provider"].(string)
			note = fmt.Sprintf("NPM got this certificate with the DNS challenge (%s): set the DNS provider in Certificates & TLS > ACME & DNS-01 and add its caddy-dns plugin in the Build Center.", prov)
		}
		for _, n := range cert.DomainNames {
			if strings.HasPrefix(n, "*.") {
				note += " It was a wildcard certificate (" + n + "): add it under Certificates & TLS > Wildcards to share it."
				break
			}
		}
		c.Notes = append(c.Notes, note)
	}
}

// forwardTarget splits NPM's forward host, which may carry a path ("app/sub").
func forwardTarget(host string) (string, string) {
	host = strings.TrimSpace(host)
	if i := strings.IndexByte(host, '/'); i > 0 {
		return host[:i], "/" + strings.Trim(host[i+1:], "/")
	}
	return host, ""
}

func convertNPMProxy(p npmProxy) Candidate {
	fh, prefix := forwardTarget(p.ForwardHost)
	h := models.Host{Name: firstOr(p.DomainNames, "NPM host"), Hostnames: strings.Join(p.DomainNames, "\n"), Type: "reverse_proxy",
		DestScheme: orDefault(p.ForwardScheme, "http"), DestHost: fh, DestPort: numStr(p.ForwardPort), PrependPrefix: prefix,
		WebSocket: truthy(p.AllowWebsocket), ProxyHeaders: defaultHeaders()}
	c := Candidate{Source: "NPM proxy host " + strings.Join(p.DomainNames, ", ")}
	npmTLS(&h, &c, p.CertificateID, p.Certificate, truthy(p.SSLForced), truthy(p.HSTSEnabled))
	if !truthy(p.Enabled) {
		c.Notes = append(c.Notes, "Was disabled in Nginx Proxy Manager.")
	}
	if truthy(p.HSTSSubdomains) {
		c.Notes = append(c.Notes, "HSTS includeSubDomains is not set by CMDdy (HSTS covers this host only).")
	}
	if truthy(p.CachingEnabled) {
		c.Notes = append(c.Notes, "NPM's asset caching has no equivalent; Caddy passes the upstream's cache headers through.")
	}
	if truthy(p.BlockExploits) {
		c.Notes = append(c.Notes, "\"Block common exploits\" was on: turn on the web application firewall (Threat Blocking tab) for similar protection.")
	}
	npmAdvanced(p.AdvancedConfig, &h.ProxyHeaders, &h.ImportNotes, &c.Notes, "")
	if p.AccessList != nil {
		npmAccess(p.AccessList, &h, &c)
	} else if hasCert(p.AccessListID) {
		c.Notes = append(c.Notes, "NPM access list not copied (export the database file to bring it along): rebuild it under Access Control and pick it on the host.")
	}
	for _, l := range p.Locations {
		path := strings.TrimSpace(l.Path)
		if path == "" || l.ForwardHost == "" {
			continue
		}
		if !strings.HasSuffix(path, "*") {
			path = strings.TrimSuffix(path, "/") + "/*"
		}
		lh, lp := forwardTarget(l.ForwardHost)
		r := models.Route{PathMatcher: path, Type: "reverse_proxy", DestScheme: orDefault(l.ForwardScheme, "http"),
			DestHost: lh, DestPort: numStr(l.ForwardPort), PrependPrefix: lp, WebSocket: h.WebSocket, ProxyHeaders: defaultHeaders()}
		var routeNotes string
		npmAdvanced(l.AdvancedConfig, &r.ProxyHeaders, &routeNotes, &c.Notes, "location "+l.Path)
		r.Notes = routeNotes
		c.Routes = append(c.Routes, r)
	}
	c.Host = h
	return c
}

var (
	ngxSetHeader = regexp.MustCompile(`^proxy_set_header\s+(\S+)\s+(.+?);$`)
	ngxAddHeader = regexp.MustCompile(`^(?:add_header|more_set_headers)\s+(?:"?)([A-Za-z0-9-]+)(?::\s*|\s+)(.+?)(?:"?)(?:\s+always)?;$`)
	ngxHide      = regexp.MustCompile(`^proxy_hide_header\s+(\S+);$`)
)

// npmAdvanced converts the common one-line Nginx directives of NPM's custom config
// (request/response headers); everything else is kept in the notes for reference.
func npmAdvanced(cfg string, ph *models.ProxyHeaders, keep *string, notes *[]string, where string) {
	cfg = strings.TrimSpace(cfg)
	if cfg == "" {
		return
	}
	var rest []string
	converted := 0
	for _, l := range strings.Split(cfg, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		switch {
		case ngxSetHeader.MatchString(t):
			m := ngxSetHeader.FindStringSubmatch(t)
			name, val := m[1], strings.Trim(m[2], `"'`)
			if forwardHeaders[strings.ToLower(name)] != nil && strings.HasPrefix(val, "$") {
				converted++ // a standard forwarding header with nginx's value: CMDdy sends it already
				continue
			}
			if strings.Contains(val, "$") {
				rest = append(rest, t)
				continue
			}
			addLine(&ph.Custom, name+" "+quoteToken(val))
			converted++
		case ngxAddHeader.MatchString(t):
			m := ngxAddHeader.FindStringSubmatch(t)
			val := strings.Trim(m[2], `"'`)
			if strings.Contains(val, "$") {
				rest = append(rest, t)
				continue
			}
			addLine(&ph.CustomDown, m[1]+" "+quoteToken(val))
			converted++
		case ngxHide.MatchString(t):
			addLine(&ph.CustomDown, "-"+ngxHide.FindStringSubmatch(t)[1])
			converted++
		default:
			rest = append(rest, t)
		}
	}
	label := "NPM custom Nginx configuration"
	if where != "" {
		label += " on " + where
	}
	if converted > 0 {
		*notes = append(*notes, fmt.Sprintf("%s: %d header line(s) became proxy headers.", label, converted))
	}
	if len(rest) > 0 {
		*notes = append(*notes, label+" can't be converted; it is kept in the notes for reference.")
		if *keep != "" {
			*keep += "\n\n"
		}
		*keep += "Nginx config from NPM" + map[bool]string{true: " (" + where + ")", false: ""}[where != ""] + ":\n" + strings.Join(rest, "\n")
	}
}

// npmAccess turns an NPM access list into a CMDdy access list (IP rules) and basic auth
// group (users with their passwords when they come from the database file).
func npmAccess(a *npmAccessList, h *models.Host, c *Candidate) {
	name := "NPM: " + orDefault(a.Name, "access list "+numStr(a.ID))
	if len(a.Clients) > 0 {
		al := &models.AccessList{Name: name, DefaultAction: "deny", DenyAction: "403", Description: "Imported from Nginx Proxy Manager"}
		// NPM writes the rules in order and ends with "deny all".
		for _, cl := range a.Clients {
			addr := strings.TrimSpace(cl.Address)
			if addr == "" {
				continue
			}
			act := "allow"
			if strings.EqualFold(cl.Directive, "deny") {
				act = "deny"
			}
			rule := models.AccessRule{Action: act, Type: "ip", Value: addr}
			if addr == "all" {
				rule = models.AccessRule{Action: act, Type: "any"}
			}
			al.Rules = append(al.Rules, rule)
		}
		if len(al.Rules) > 0 {
			c.AccessList = al
			c.Notes = append(c.Notes, fmt.Sprintf("NPM access list %q became the IP access list %q.", a.Name, name))
		}
	}
	if len(a.Items) > 0 {
		g := &models.BasicAuthGroup{Name: name, SourceType: "inline"}
		missing := 0
		for _, it := range a.Items {
			if strings.TrimSpace(it.Username) == "" {
				continue
			}
			if it.Password == "" {
				missing++
			}
			g.Users = append(g.Users, models.BasicAuthUser{Username: it.Username, Password: it.Password})
		}
		if missing > 0 {
			c.Notes = append(c.Notes, fmt.Sprintf("NPM access list %q has %d user(s) without a password here (the API hides them): import the database file, or set the passwords under Access Control > Basic auth.", a.Name, missing))
			var keep []models.BasicAuthUser
			for _, u := range g.Users {
				if u.Password != "" {
					keep = append(keep, u)
				}
			}
			g.Users = keep
		}
		if len(g.Users) > 0 {
			c.BasicAuth = g
			c.Notes = append(c.Notes, fmt.Sprintf("NPM access list users (%d) became the basic auth group %q.", len(g.Users), name))
			if c.AccessList != nil && truthy(a.SatisfyAny) {
				c.Notes = append(c.Notes, "NPM's \"satisfy any\" (address OR password) has no equivalent: CMDdy requires both. Remove one of them if needed.")
			}
		}
	}
	if truthy(a.PassAuth) {
		c.Notes = append(c.Notes, "NPM's \"pass auth to host\" is the default in Caddy (the Authorization header reaches the upstream).")
	}
}

func convertNPMRedirect(r npmRedirect) Candidate {
	code := numStr(r.ForwardHTTPCode)
	if code == "" {
		code = "301"
	}
	scheme := r.ForwardScheme
	if scheme == "" || scheme == "auto" {
		scheme = "{scheme}"
	}
	target := scheme + "://" + r.ForwardDomainName
	if truthy(r.PreservePath) {
		target += "{uri}"
	}
	h := models.Host{Name: firstOr(r.DomainNames, "NPM redirect"), Hostnames: strings.Join(r.DomainNames, "\n"), Type: "custom",
		CustomConfig: "redir " + target + " " + code, ProxyHeaders: defaultHeaders()}
	c := Candidate{Source: "NPM redirection " + strings.Join(r.DomainNames, ", ") + " → " + r.ForwardDomainName}
	npmTLS(&h, &c, r.CertificateID, r.Certificate, truthy(r.SSLForced), truthy(r.HSTSEnabled))
	if !truthy(r.Enabled) {
		c.Notes = append(c.Notes, "Was disabled in Nginx Proxy Manager.")
	}
	if strings.TrimSpace(r.AdvancedConfig) != "" {
		c.Notes = append(c.Notes, "NPM custom Nginx configuration can't be converted; it is kept in the notes for reference.")
		h.Notes = "Nginx config from NPM:\n" + strings.TrimSpace(r.AdvancedConfig)
	}
	c.Host = h
	return c
}

func convertNPMDead(x npmDead) Candidate {
	h := models.Host{Name: firstOr(x.DomainNames, "NPM 404 host"), Hostnames: strings.Join(x.DomainNames, "\n"), Type: "custom",
		CustomConfig: "respond \"Not Found\" 404", ProxyHeaders: defaultHeaders()}
	c := Candidate{Source: "NPM 404 host " + strings.Join(x.DomainNames, ", ")}
	npmTLS(&h, &c, x.CertificateID, x.Certificate, truthy(x.SSLForced), truthy(x.HSTSEnabled))
	if !truthy(x.Enabled) {
		c.Notes = append(c.Notes, "Was disabled in Nginx Proxy Manager.")
	}
	c.Host = h
	return c
}

// convertNPMStream makes one Layer 4 host per forwarded transport: a TCP + UDP stream
// becomes two hosts so UDP is also dialled over UDP.
func convertNPMStream(s npmStream) []Candidate {
	var out []Candidate
	for _, proto := range []string{"tcp", "udp"} {
		if (proto == "tcp" && !truthy(s.TCPForwarding)) || (proto == "udp" && !truthy(s.UDPForwarding)) {
			continue
		}
		port := numStr(s.IncomingPort)
		h := models.Host{Name: fmt.Sprintf("Stream %s/%s", port, proto), Type: "l4", L4Protocol: proto, L4Matcher: "any", TLSMode: "off",
			Listeners:    []models.Listener{{Enabled: true, Scheme: proto, Port: port}},
			Upstreams:    []models.Upstream{{Enabled: true, Scheme: proto, Host: s.ForwardingHost, Port: numStr(s.ForwardingPort)}},
			ProxyHeaders: defaultHeaders()}
		c := Candidate{Host: h, Source: fmt.Sprintf("NPM stream %s (%s) → %s:%s", port, proto, s.ForwardingHost, numStr(s.ForwardingPort))}
		c.Notes = append(c.Notes, "Layer 4 hosts need the caddy-l4 plugin in Caddy (Build Center).")
		if !truthy(s.Enabled) {
			c.Notes = append(c.Notes, "Was disabled in Nginx Proxy Manager.")
		}
		out = append(out, c)
	}
	return out
}

func firstOr(l []string, d string) string {
	if len(l) > 0 && l[0] != "" {
		return l[0]
	}
	return d
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

// readNPMSQLite reads the hosts from a copy of NPM's database (never the original).
func readNPMSQLite(data []byte) (npmData, error) {
	var d npmData
	dir, err := os.MkdirTemp("", "cmddy-npm-")
	if err != nil {
		return d, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "npm.sqlite")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return d, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return d, err
	}
	defer db.Close()
	jsonCols := map[string]bool{"domain_names": true, "locations": true, "meta": true}
	rows := func(q string) ([]map[string]any, error) {
		r, err := db.Query(q)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		cols, _ := r.Columns()
		var out []map[string]any
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				return nil, err
			}
			m := map[string]any{}
			for i, c := range cols {
				v := vals[i]
				if b, ok := v.([]byte); ok {
					v = string(b)
				}
				if s, ok := v.(string); ok && jsonCols[c] {
					var j any
					if json.Unmarshal([]byte(s), &j) == nil {
						v = j
					}
				}
				m[c] = v
			}
			out = append(out, m)
		}
		return out, r.Err()
	}
	conv := func(list []map[string]any, dst any) error {
		b, _ := json.Marshal(list)
		return json.Unmarshal(b, dst)
	}
	pr, err := rows(`SELECT * FROM proxy_host WHERE is_deleted = 0`)
	if err != nil {
		return d, fmt.Errorf("this doesn't look like Nginx Proxy Manager's database: %w", err)
	}
	if err := conv(pr, &d.Proxy); err != nil {
		return d, err
	}
	if rr, err := rows(`SELECT * FROM redirection_host WHERE is_deleted = 0`); err == nil {
		_ = conv(rr, &d.Redirect)
	}
	if rr, err := rows(`SELECT * FROM dead_host WHERE is_deleted = 0`); err == nil {
		_ = conv(rr, &d.Dead)
	}
	if sr, err := rows(`SELECT * FROM stream WHERE is_deleted = 0`); err == nil {
		_ = conv(sr, &d.Stream)
	}
	if cr, err := rows(`SELECT * FROM certificate WHERE is_deleted = 0`); err == nil {
		_ = conv(cr, &d.Certs)
	}
	if ar, err := rows(`SELECT * FROM access_list WHERE is_deleted = 0`); err == nil {
		_ = conv(ar, &d.Access)
		for i := range d.Access {
			id := numStr(d.Access[i].ID)
			if _, err := strconv.Atoi(id); err != nil {
				continue
			}
			if cl, err := rows(`SELECT address, directive FROM access_list_client WHERE access_list_id = ` + id); err == nil {
				_ = conv(cl, &d.Access[i].Clients)
			}
			if au, err := rows(`SELECT username, password FROM access_list_auth WHERE access_list_id = ` + id); err == nil {
				_ = conv(au, &d.Access[i].Items)
			}
		}
	}
	return d, nil
}
