// Package importer turns other proxies' configurations (a Caddyfile, Nginx Proxy
// Manager) into CMDdy hosts. It only reads; the caller creates the hosts.
package importer

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Candidate is one host found in the imported configuration.
type Candidate struct {
	Host   models.Host    `json:"host"`
	Routes []models.Route `json:"routes"`
	Notes  []string       `json:"notes"`  // what was not (fully) converted
	Source string         `json:"source"` // short description of where it came from
	// BasicAuth and AccessList are created with the host (or reused when one with the
	// same name exists) and assigned to it.
	BasicAuth  *models.BasicAuthGroup `json:"basic_auth,omitempty"`
	AccessList *models.AccessList     `json:"access_list,omitempty"`
}

// ---------- Caddyfile ----------

type node struct {
	tokens   []string
	children []*node
	block    bool   // the line opened a { } block (possibly empty)
	raw      string // original text of the line (and its block)
}

// handledMark prefixes the tokens of directives already converted elsewhere (the
// matcher and action of an IP filter); renderNodes drops it.
const handledMark = "\x00handled"

// tokenizeLine splits a Caddyfile line into tokens, honouring quotes and backticks.
func tokenizeLine(line string) []string {
	var out []string
	var cur strings.Builder
	inQ, inB, has := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case inQ:
			if c == '\\' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else if c == '"' {
				inQ = false
			} else {
				cur.WriteByte(c)
			}
		case inB:
			if c == '`' {
				inB = false
			} else {
				cur.WriteByte(c)
			}
		case c == '"':
			inQ, has = true, true
		case c == '`':
			inB, has = true, true
		case c == '#' && cur.Len() == 0 && !has:
			return out
		case c == ' ' || c == '\t':
			if cur.Len() > 0 || has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 || has {
		out = append(out, cur.String())
	}
	return out
}

// parseBlocks builds a tree of directive lines from Caddyfile text. "a { b }" on one
// line is read as a block with one child.
func parseBlocks(text string) ([]*node, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	root := &node{}
	stack := []*node{root}
	starts := []int{0}
	for i, l := range lines {
		toks := tokenizeLine(strings.TrimSpace(l))
		if len(toks) == 0 {
			continue
		}
		parent := stack[len(stack)-1]
		if len(toks) > 2 && toks[len(toks)-1] == "}" {
			if j := indexOf(toks, "{"); j > 0 && j < len(toks)-1 {
				n := &node{tokens: toks[:j], block: true, raw: l}
				if inner := toks[j+1 : len(toks)-1]; len(inner) > 0 {
					n.children = []*node{{tokens: inner, raw: strings.Join(inner, " ")}}
				}
				parent.children = append(parent.children, n)
				continue
			}
		}
		if len(toks) == 1 && toks[0] == "}" {
			if len(stack) == 1 {
				return nil, fmt.Errorf("line %d: unexpected }", i+1)
			}
			blk := stack[len(stack)-1]
			blk.raw = strings.Join(lines[starts[len(starts)-1]:i+1], "\n")
			stack, starts = stack[:len(stack)-1], starts[:len(starts)-1]
			continue
		}
		opens := toks[len(toks)-1] == "{"
		if opens {
			toks = toks[:len(toks)-1]
		}
		n := &node{tokens: toks, raw: l, block: opens}
		parent.children = append(parent.children, n)
		if opens {
			stack = append(stack, n)
			starts = append(starts, i)
		}
	}
	if len(stack) != 1 {
		return nil, fmt.Errorf("a { block is not closed")
	}
	return root.children, nil
}

func indexOf(l []string, s string) int {
	for i, x := range l {
		if x == s {
			return i
		}
	}
	return -1
}

// quoteToken writes a token back in Caddyfile syntax.
func quoteToken(t string) string {
	if t == "" || strings.ContainsAny(t, " \t\"") || strings.HasPrefix(t, "#") {
		return strconv.Quote(t)
	}
	return t
}

// renderNodes writes nodes back as Caddyfile text (Custom block hosts and routes, after
// snippets were expanded).
func renderNodes(ns []*node, indent string) string {
	var b strings.Builder
	for _, n := range ns {
		toks := n.tokens
		if len(toks) > 0 && toks[0] == handledMark {
			toks = toks[1:]
		}
		q := make([]string, len(toks))
		for i, t := range toks {
			q[i] = quoteToken(t)
		}
		line := indent + strings.Join(q, " ")
		if n.block {
			b.WriteString(line + " {\n")
			b.WriteString(renderNodes(n.children, indent+"\t"))
			b.WriteString(indent + "}\n")
		} else {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

var argRe = regexp.MustCompile(`\{args(?:\[(\d+)\]|\.(\d+))\}`)

// expandImports replaces "import <snippet> [args]" and "invoke <named route>" with the
// directives of the snippet or route (named routes are kept under "&name").
func expandImports(ns []*node, snippets map[string]*node, depth int, notes *[]string) []*node {
	var out []*node
	for _, n := range ns {
		if len(n.tokens) >= 2 && n.tokens[0] == "import" && depth < 10 {
			if s, ok := snippets[n.tokens[1]]; ok {
				out = append(out, expandImports(substArgs(s.children, n.tokens[2:]), snippets, depth+1, notes)...)
				continue
			}
			*notes = append(*notes, fmt.Sprintf("import %s: other files are not read; copy those directives in by hand.", n.tokens[1]))
		}
		if len(n.tokens) == 2 && n.tokens[0] == "invoke" && depth < 10 {
			if s, ok := snippets["&"+n.tokens[1]]; ok {
				out = append(out, expandImports(s.children, snippets, depth+1, notes)...)
				continue
			}
		}
		c := *n
		c.children = expandImports(n.children, snippets, depth, notes)
		out = append(out, &c)
	}
	return out
}

func substArgs(ns []*node, args []string) []*node {
	sub := func(t string) string {
		if t == "{args[:]}" || t == "{args...}" {
			return strings.Join(args, " ")
		}
		return argRe.ReplaceAllStringFunc(t, func(m string) string {
			p := argRe.FindStringSubmatch(m)
			i, _ := strconv.Atoi(p[1] + p[2])
			if i < len(args) {
				return args[i]
			}
			return ""
		})
	}
	out := make([]*node, 0, len(ns))
	for _, n := range ns {
		c := &node{block: n.block, raw: n.raw}
		for _, t := range n.tokens {
			c.tokens = append(c.tokens, sub(t))
		}
		c.children = substArgs(n.children, args)
		out = append(out, c)
	}
	return out
}

type upstream struct{ scheme, host, port string }

func parseUpstream(s string) (upstream, bool) {
	u := upstream{scheme: "http"}
	if strings.Contains(s, "://") {
		p, err := url.Parse(s)
		if err != nil || p.Host == "" || (p.Scheme != "http" && p.Scheme != "https") {
			return u, false
		}
		u.scheme = p.Scheme
		s = p.Host
	}
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "unix/") || strings.Contains(s, "/") {
		return u, false
	}
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		h, p = s, ""
	}
	if h == "" {
		h = "localhost" // ":8080" means this machine
	}
	if p == "" {
		if u.scheme == "https" {
			p = "443"
		} else {
			p = "80"
		}
	}
	u.host, u.port = h, p
	return u, true
}

// joinUpstreams writes upstreams the way host and route dest fields hold them: hosts
// comma separated, the first port as the default and other ports on their host.
func joinUpstreams(us []upstream) (scheme, hosts, port string) {
	if len(us) == 0 {
		return "http", "", ""
	}
	scheme, port = us[0].scheme, us[0].port
	var l []string
	for i, u := range us {
		a := u.host
		if strings.Contains(a, ":") {
			a = "[" + a + "]"
		}
		if i > 0 && u.port != port {
			a += ":" + u.port
		}
		l = append(l, a)
	}
	return scheme, strings.Join(l, ","), port
}

// siteAddresses splits a site block's address tokens into hostnames and extra ports.
func siteAddresses(toks []string) (names []string, ports []string, httpOnly bool) {
	httpOnly = true
	for _, t := range toks {
		for _, a := range strings.Split(t, ",") {
			a = strings.TrimSpace(a)
			if a == "" {
				continue
			}
			scheme := ""
			if i := strings.Index(a, "://"); i > 0 {
				scheme, a = a[:i], a[i+3:]
			}
			if i := strings.IndexByte(a, '/'); i >= 0 {
				a = a[:i]
			}
			host, port := a, ""
			if h, p, err := net.SplitHostPort(a); err == nil {
				host, port = h, p
			}
			if scheme != "http" && port != "80" {
				httpOnly = false
			}
			if port != "" && port != "80" && port != "443" && !containsStr(ports, port) {
				ports = append(ports, port)
			}
			if host != "" {
				names = append(names, host)
			}
		}
	}
	return names, ports, httpOnly
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ParseCaddyfile converts each site block into a host. Snippets are expanded; named
// matchers, handle blocks, basic auth and IP filters become routes and host settings;
// a wildcard site that dispatches on "host" matchers is split into one host per name;
// and a caddy-l4 "layer4" global option becomes Layer 4 hosts. Sites that use
// directives CMDdy has no form for become "Custom block" hosts with their directives
// kept as they are.
func ParseCaddyfile(text string) ([]Candidate, []string, error) {
	blocks, err := parseBlocks(text)
	if err != nil {
		return nil, nil, err
	}
	var out []Candidate
	var warnings []string
	snippets := map[string]*node{}
	for _, b := range blocks {
		if len(b.tokens) == 1 && strings.HasPrefix(b.tokens[0], "(") && strings.HasSuffix(b.tokens[0], ")") {
			snippets[strings.Trim(b.tokens[0], "()")] = b
		}
		if len(b.tokens) == 1 && strings.HasPrefix(b.tokens[0], "&(") && strings.HasSuffix(b.tokens[0], ")") {
			snippets["&"+strings.Trim(b.tokens[0], "&()")] = b
		}
	}
	for _, b := range blocks {
		if len(b.tokens) == 0 {
			ws, l4 := globalOptions(b, snippets)
			warnings = append(warnings, ws...)
			out = append(out, l4...)
			continue
		}
		if strings.HasPrefix(b.tokens[0], "(") || strings.HasPrefix(b.tokens[0], "&(") {
			continue
		}
		if !b.block {
			warnings = append(warnings, fmt.Sprintf("Skipped %q: not a site block.", strings.Join(b.tokens, " ")))
			continue
		}
		var notes []string
		children := expandImports(b.children, snippets, 0, &notes)
		cs := convertSite(b.tokens, children)
		if len(cs) > 0 && len(notes) > 0 {
			cs[0].Notes = append(notes, cs[0].Notes...)
		}
		out = append(out, cs...)
	}
	if len(out) == 0 {
		warnings = append(warnings, "No site blocks were found.")
	}
	return out, warnings, nil
}

// globalOptions says where global options belong in CMDdy and converts a caddy-l4
// "layer4" app into Layer 4 hosts.
func globalOptions(b *node, snippets map[string]*node) ([]string, []Candidate) {
	var w []string
	var l4 []Candidate
	where := map[string]string{
		"email":              "Certificates & TLS > ACME & DNS-01 (ACME email)",
		"acme_ca":            "Certificates & TLS > ACME & DNS-01 (certificate authority)",
		"acme_dns":           "Certificates & TLS > ACME & DNS-01 (DNS-01 provider; add its caddy-dns plugin in the Build Center)",
		"http_port":          "Settings > Caddy > Listening ports",
		"https_port":         "Settings > Caddy > Listening ports",
		"storage":            "Certificates & TLS > Storage",
		"order":              "not needed: CMDdy orders its directives itself",
		"admin":              "not needed: CMDdy manages Caddy's admin endpoint",
		"servers":            "Settings (trusted proxies) or a host's Advanced (Code) tab",
		"log":                "Settings > Requests (request log)",
		"debug":              "Settings > Caddy",
		"auto_https":         "each host's Certificates & TLS tab",
		"crowdsec":           "Threat Blocking > CrowdSec",
		"local_certs":        "each host's Certificates & TLS tab (Internal CA)",
		"skip_install_trust": "Certificates & TLS > Local CA",
	}
	var unknown []string
	for _, o := range expandImports(b.children, snippets, 0, &w) {
		if len(o.tokens) == 0 {
			continue
		}
		name := o.tokens[0]
		if name == "layer4" {
			l4 = append(l4, layer4App(o)...)
			continue
		}
		val := strings.Join(o.tokens[1:], " ")
		if p, ok := where[name]; ok {
			if val != "" {
				w = append(w, fmt.Sprintf("Global option %s %s: set it in %s.", name, val, p))
			} else {
				w = append(w, fmt.Sprintf("Global option %s: %s.", name, p))
			}
			continue
		}
		unknown = append(unknown, name)
	}
	if len(unknown) > 0 {
		w = append(w, "Global options not imported: "+strings.Join(unknown, ", ")+". CMDdy writes the global block from its Settings pages.")
	}
	return w, l4
}

// L4 matcher names CMDdy offers (caddy-l4 Caddyfile matcher names).
var l4MatcherNames = map[string]bool{"tls": true, "quic": true, "http": true, "ssh": true, "rdp": true, "postgres": true, "openvpn": true,
	"wireguard": true, "dns": true, "socks4": true, "socks5": true, "xmpp": true, "winbox": true, "proxy_protocol": true, "regexp": true}

// layer4App converts "layer4 { :22 { @ssh ssh  route @ssh { proxy 10.0.0.2:22 } } }".
// Each route becomes a host; hosts on the same port are tried in order.
func layer4App(n *node) []Candidate {
	var out []Candidate
	for _, srv := range n.children {
		if !srv.block || len(srv.tokens) == 0 {
			continue
		}
		var ports []string
		tcp, udp := false, false
		for _, a := range srv.tokens {
			for _, x := range strings.Split(a, ",") {
				x = strings.TrimSpace(x)
				isUDP := strings.HasPrefix(x, "udp/")
				x = strings.TrimPrefix(strings.TrimPrefix(x, "udp/"), "tcp/")
				_, p, err := net.SplitHostPort(x)
				if err != nil {
					p = strings.TrimPrefix(x, ":")
				}
				if p == "" {
					continue
				}
				if isUDP {
					udp = true
				} else {
					tcp = true
				}
				if !containsStr(ports, p) {
					ports = append(ports, p)
				}
			}
		}
		proto := "tcp"
		if tcp && udp {
			proto = "both"
		} else if udp {
			proto = "udp"
		}
		matchers := map[string][]string{}
		for _, ch := range srv.children {
			if len(ch.tokens) > 0 && strings.HasPrefix(ch.tokens[0], "@") {
				name := ch.tokens[0]
				if ch.block {
					for _, m := range ch.children {
						matchers[name] = append(matchers[name], strings.Join(m.tokens, " "))
					}
				} else {
					matchers[name] = append(matchers[name], strings.Join(ch.tokens[1:], " "))
				}
			}
		}
		idx := 0
		for _, ch := range srv.children {
			if len(ch.tokens) == 0 || ch.tokens[0] != "route" {
				continue
			}
			idx++
			h := models.Host{Name: fmt.Sprintf("L4 %s/%s", strings.Join(ports, ","), proto), Type: "l4", L4Protocol: proto, L4Matcher: "any",
				TLSMode: "off", ProxyHeaders: defaultHeaders()}
			if idx > 1 {
				h.Name += fmt.Sprintf(" #%d", idx)
			}
			for _, p := range ports {
				h.Listeners = append(h.Listeners, models.Listener{Enabled: true, Scheme: models.L4Transport(proto), Port: p})
			}
			c := Candidate{Source: "layer4 " + strings.Join(srv.tokens, " ") + " " + strings.Join(ch.tokens, " ")}
			ok := true
			if len(ch.tokens) > 1 {
				lines := matchers[ch.tokens[1]]
				switch {
				case len(lines) == 1 && l4MatcherNames[strings.Fields(lines[0] + " x")[0]]:
					f := strings.Fields(lines[0])
					h.L4Matcher = f[0]
					switch {
					case len(f) == 1:
					case f[0] == "tls" && len(f) > 2 && f[1] == "sni":
						h.L4SNI = strings.Join(f[2:], ", ")
					case f[0] == "tls" && len(f) > 2 && f[1] == "alpn":
						h.L4ALPN = strings.Join(f[2:], ", ")
					case f[0] == "http" && len(f) > 2 && f[1] == "host":
						h.L4SNI = strings.Join(f[2:], ", ")
					case f[0] == "regexp" && len(f) >= 2:
						h.L4RegexPattern = f[len(f)-1]
						if len(f) == 3 {
							h.L4RegexCount, _ = strconv.Atoi(f[1])
						}
					default:
						h.L4Matcher, h.CustomConfig = "custom", strings.Join(lines, "\n")
					}
				case len(lines) > 0:
					h.L4Matcher, h.CustomConfig = "custom", strings.Join(lines, "\n")
				default:
					ok = false
				}
			}
			var ups []upstream
			for _, hd := range ch.children {
				if len(hd.tokens) == 0 {
					continue
				}
				switch hd.tokens[0] {
				case "proxy":
					targets := append([]string{}, hd.tokens[1:]...)
					for _, sub := range hd.children {
						if len(sub.tokens) > 1 && sub.tokens[0] == "upstream" {
							targets = append(targets, sub.tokens[1])
						} else if len(sub.tokens) == 2 && sub.tokens[0] == "proxy_protocol" {
							h.L4ProxyProtocol = sub.tokens[1]
						}
					}
					for _, t := range targets {
						t = strings.TrimPrefix(strings.TrimPrefix(t, "udp/"), "tcp/")
						hh, pp, err := net.SplitHostPort(t)
						if err != nil {
							ok = false
							continue
						}
						ups = append(ups, upstream{host: hh, port: pp})
					}
				case "proxy_protocol":
					// Reads the PROXY header from clients; nothing to set.
				default:
					ok = false
				}
			}
			upScheme := "tcp"
			if proto == "udp" {
				upScheme = "udp"
			}
			for _, u := range ups {
				h.Upstreams = append(h.Upstreams, models.Upstream{Enabled: true, Scheme: upScheme, Host: u.host, Port: u.port})
			}
			if !ok || len(ups) == 0 {
				c.Notes = append(c.Notes, "Parts of this layer4 route have no form in CMDdy; check the matcher and upstreams.")
			}
			c.Notes = append(c.Notes, "Layer 4 hosts need the caddy-l4 plugin in Caddy (Build Center).")
			c.Host = h
			out = append(out, c)
		}
	}
	return out
}

// matcher is a named matcher CMDdy can use: paths, hosts, or client addresses.
type matcher struct {
	paths   []string
	hosts   []string
	ips     []string
	notIP   bool
	complex bool // anything else
}

func parseMatcher(n *node) matcher {
	var m matcher
	var lines [][]string
	if n.block {
		for _, c := range n.children {
			lines = append(lines, c.tokens)
		}
	} else if len(n.tokens) > 1 {
		lines = append(lines, n.tokens[1:])
	}
	if len(lines) == 0 {
		m.complex = true
	}
	for _, l := range lines {
		neg := false
		if len(l) > 0 && l[0] == "not" {
			neg, l = true, l[1:]
		}
		if len(l) < 2 {
			m.complex = true
			continue
		}
		switch {
		case l[0] == "path" && !neg:
			m.paths = append(m.paths, l[1:]...)
		case l[0] == "host" && !neg:
			m.hosts = append(m.hosts, l[1:]...)
		case l[0] == "remote_ip" || l[0] == "client_ip":
			if len(m.ips) > 0 && m.notIP != neg {
				m.complex = true
			}
			m.notIP = neg
			for _, x := range l[1:] {
				if x != "forwarded" {
					m.ips = append(m.ips, x)
				}
			}
		default:
			m.complex = true
		}
	}
	kinds := 0
	for _, k := range [][]string{m.paths, m.hosts, m.ips} {
		if len(k) > 0 {
			kinds++
		}
	}
	if kinds > 1 {
		m.complex = true
	}
	return m
}

// siteConv holds the state of one site block's conversion.
type siteConv struct {
	h          models.Host
	routes     []models.Route
	notes      []string
	ok         bool
	matchers   map[string]matcher
	basicAuth  *models.BasicAuthGroup
	sourceName string
}

func convertSite(addrTokens []string, children []*node) []Candidate {
	names, ports, httpOnly := siteAddresses(addrTokens)
	if split := splitWildcard(addrTokens, children, ports, httpOnly); len(split) > 0 {
		return split
	}
	return []Candidate{convertSiteBody(names, ports, httpOnly, strings.Join(addrTokens, " "), children)}
}

func newSiteHost(names, ports []string, httpOnly bool) models.Host {
	h := models.Host{Name: names0(names, ports), Hostnames: strings.Join(names, "\n"), Enabled: false,
		Port80: true, Port443: !httpOnly, TLSMode: "global", CustomPorts: strings.Join(ports, ","),
		ProxyHeaders: defaultHeaders()}
	if httpOnly {
		h.TLSMode = "off"
	}
	return h
}

func newSiteConv(names, ports []string, httpOnly bool, children []*node) *siteConv {
	s := &siteConv{h: newSiteHost(names, ports, httpOnly), ok: true, matchers: map[string]matcher{}, sourceName: names0(names, ports)}
	for _, d := range children {
		if len(d.tokens) > 0 && strings.HasPrefix(d.tokens[0], "@") {
			s.matchers[d.tokens[0]] = parseMatcher(d)
		}
	}
	return s
}

func convertSiteBody(names, ports []string, httpOnly bool, src string, children []*node) Candidate {
	s := newSiteConv(names, ports, httpOnly, children)
	s.applyAccessPatterns(children)
	for _, d := range children {
		s.directive(d)
	}
	if s.ok && s.h.Type == "" && len(s.routes) > 0 {
		s.h.Type = "reverse_proxy" // only path routes: the host itself has no default backend
	}
	if s.h.Type != "reverse_proxy" && s.h.ProxyHeaders.CustomDown != "" {
		s.ok = false // response headers are only written for proxies
	}
	c := Candidate{Source: src}
	if !s.ok || s.h.Type == "" {
		h := models.Host{Name: s.h.Name, Hostnames: s.h.Hostnames, Enabled: false, Type: "custom", Port80: s.h.Port80, Port443: s.h.Port443,
			TLSMode: s.h.TLSMode, CustomPorts: s.h.CustomPorts, CustomConfig: strings.TrimRight(renderNodes(children, ""), "\n"), ProxyHeaders: defaultHeaders()}
		if h.TLSMode == "custom" || h.TLSMode == "internal" {
			h.TLSMode = "global" // the site's own tls line is kept in the custom code
		}
		c.Host = h
		c.Notes = append(c.Notes, "Imported as a Custom block host with the site's directives unchanged: CMDdy has no form for "+strings.Join(unknownList(names, ports, httpOnly, children), ", ")+".")
		return c
	}
	c.Host, c.Routes, c.Notes, c.BasicAuth = s.h, s.routes, s.notes, s.basicAuth
	return c
}

// unknownList names the directives that made a site a Custom block.
func unknownList(names, ports []string, httpOnly bool, children []*node) []string {
	var l []string
	for _, d := range children {
		if len(d.tokens) == 0 || d.tokens[0] == handledMark || strings.HasPrefix(d.tokens[0], "@") {
			continue
		}
		t := newSiteConv(names, ports, httpOnly, children)
		t.directive(d)
		if !t.ok && !containsStr(l, d.tokens[0]) {
			l = append(l, d.tokens[0])
		}
	}
	if len(l) == 0 {
		return []string{"this combination of directives"}
	}
	return l
}

// applyAccessPatterns recognises "@x [not] remote_ip ..." used with abort, respond 403
// or error 403 and turns it into the host's IP filter (or LAN only).
func (s *siteConv) applyAccessPatterns(children []*node) {
	for _, d := range children {
		if len(d.tokens) < 2 || !isBlockAction(d) {
			continue
		}
		name := d.tokens[1]
		m, ok := s.matchers[name]
		if !ok || m.complex || len(m.ips) == 0 || s.h.IPMatchType != "" || s.h.LANOnly {
			continue
		}
		what := "the host's IP filter"
		if m.notIP && len(m.ips) == 1 && m.ips[0] == "private_ranges" {
			s.h.LANOnly = true
			what = "LAN only"
		} else {
			s.h.IPMatchType, s.h.IPMatchValues = "remote_ip", strings.Join(replacePrivate(m.ips), " ")
			s.h.IPMatchNot = !m.notIP // "@deny remote_ip X" + abort blocks those addresses
		}
		d.tokens = append([]string{handledMark}, d.tokens...)
		for _, x := range children {
			if len(x.tokens) > 0 && x.tokens[0] == name {
				x.tokens = append([]string{handledMark}, x.tokens...)
			}
		}
		s.notes = append(s.notes, "The "+name+" address filter became "+what+" (Access Control tab).")
	}
}

func replacePrivate(v []string) []string {
	var out []string
	for _, x := range v {
		if x == "private_ranges" {
			out = append(out, "192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.0/8", "fd00::/8", "::1")
			continue
		}
		out = append(out, x)
	}
	return out
}

func isBlockAction(d *node) bool {
	switch d.tokens[0] {
	case "abort":
		return len(d.tokens) == 2
	case "respond", "error":
		last := d.tokens[len(d.tokens)-1]
		return (len(d.tokens) == 3 || len(d.tokens) == 4) && (last == "403" || last == "404" || last == "401")
	}
	return false
}

// ignorable directives: CMDdy covers them or they don't change behaviour much.
var ignorable = map[string]string{
	"encode": "", "log": "Access logging is set up globally in CMDdy (Settings > Requests)",
	"skip_log": "skip_log was dropped", "log_skip": "log_skip was dropped",
}

func (s *siteConv) directive(d *node) {
	if len(d.tokens) == 0 || d.tokens[0] == handledMark || strings.HasPrefix(d.tokens[0], "@") {
		return // matcher definitions: their uses decide
	}
	name, args := d.tokens[0], d.tokens[1:]
	switch name {
	case "reverse_proxy":
		s.reverseProxy(d, args)
	case "handle_path", "handle", "route":
		s.handle(name, d, args)
	case "root":
		if a := dropStar(args); len(a) == 1 {
			s.h.RootDir = a[0]
			return
		}
		s.ok = false
	case "file_server":
		s.fileServer(d, args)
	case "tls":
		s.tls(d, args)
	case "header":
		s.header(d, args)
	case "basicauth", "basic_auth":
		s.basicAuthDirective(d, args)
	case "uri":
		if len(args) == 2 && args[0] == "strip_prefix" {
			s.h.StripPrefix = args[1]
			return
		}
		s.ok = false
	default:
		if note, ok := ignorable[name]; ok {
			if note != "" && !containsStr(s.notes, note+".") {
				s.notes = append(s.notes, note+".")
			}
			return
		}
		s.ok = false
	}
}

func (s *siteConv) fileServer(d *node, args []string) {
	if (len(dropStar(args)) > 0 && !(len(args) == 1 && args[0] == "browse")) || s.h.Type == "reverse_proxy" {
		s.ok = false
		return
	}
	s.h.Type = "static"
	if len(args) == 1 && args[0] == "browse" {
		s.h.BrowseEnabled = true
	}
	for _, ch := range d.children {
		switch {
		case len(ch.tokens) >= 1 && ch.tokens[0] == "browse":
			s.h.BrowseEnabled = true
		case len(ch.tokens) == 2 && ch.tokens[0] == "root":
			s.h.RootDir = ch.tokens[1]
		case len(ch.tokens) >= 1 && (ch.tokens[0] == "precompressed" || ch.tokens[0] == "index" || ch.tokens[0] == "hide"):
			s.notes = append(s.notes, "file_server "+ch.tokens[0]+" was dropped.")
		default:
			s.ok = false
		}
	}
}

func (s *siteConv) tls(d *node, args []string) {
	switch {
	case len(args) == 1 && args[0] == "internal" && len(d.children) == 0:
		s.h.TLSMode = "internal"
	case len(args) == 2 && len(d.children) == 0:
		s.h.TLSMode, s.h.TLSCertFile, s.h.TLSKeyFile = "custom", args[0], args[1]
	case len(args) == 1 && strings.Contains(args[0], "@") && len(d.children) == 0:
		s.notes = append(s.notes, "The per-site ACME email "+args[0]+" was dropped: set the email once in Certificates & TLS > ACME & DNS-01.")
	case len(args) == 0 || (len(args) == 1 && strings.Contains(args[0], "@")):
		for _, ch := range d.children {
			if len(ch.tokens) == 0 {
				continue
			}
			switch ch.tokens[0] {
			case "protocols":
				p := ch.tokens[1:]
				switch {
				case len(p) == 1 && p[0] == "tls1.3":
					s.h.TLSProtocols = "tls1.3"
				case len(p) >= 1 && p[0] == "tls1.2":
					s.h.TLSProtocols = "tls1.2-tls1.3"
				}
			case "dns":
				prov := ""
				if len(ch.tokens) > 1 {
					prov = " (" + ch.tokens[1] + ")"
				}
				s.notes = append(s.notes, "This site used the DNS-01 challenge"+prov+": set the DNS provider in Certificates & TLS > ACME & DNS-01 and add its caddy-dns plugin in the Build Center.")
			case "issuer":
				if len(ch.tokens) > 1 && ch.tokens[1] == "internal" {
					s.h.TLSMode = "internal"
				} else {
					s.notes = append(s.notes, "tls issuer "+strings.Join(ch.tokens[1:], " ")+" was dropped: set the certificate authority in Certificates & TLS.")
				}
			case "resolvers", "propagation_timeout", "propagation_delay", "key_type", "ca", "ciphers", "curves", "alpn":
				s.notes = append(s.notes, "tls "+ch.tokens[0]+" was dropped.")
			default:
				s.ok = false
			}
		}
	default:
		s.ok = false
	}
}

// header: "header Name value" and "header { Name value }" set response headers.
func (s *siteConv) header(d *node, args []string) {
	var lines []string
	plain := func(n string) bool { return n != "" && !strings.ContainsAny(n[:1], "+?>@/*") }
	switch {
	case len(args) >= 2 && plain(args[0]) && !strings.HasPrefix(args[0], "-") && len(d.children) == 0:
		lines = append(lines, args[0]+" "+quoteToken(strings.Join(args[1:], " ")))
	case len(args) == 1 && strings.HasPrefix(args[0], "-") && len(d.children) == 0:
		lines = append(lines, args[0])
	case len(args) == 0 && len(d.children) > 0:
		for _, ch := range d.children {
			t := ch.tokens
			switch {
			case len(t) == 1 && strings.HasPrefix(t[0], "-"):
				lines = append(lines, t[0])
			case len(t) >= 2 && plain(t[0]) && !strings.HasPrefix(t[0], "-"):
				lines = append(lines, t[0]+" "+quoteToken(strings.Join(t[1:], " ")))
			default:
				s.ok = false
				return
			}
		}
	default:
		s.ok = false
		return
	}
	for _, l := range lines {
		addLine(&s.h.ProxyHeaders.CustomDown, l)
	}
}

// basicAuthDirective converts "basic_auth { user hash }" into a basic auth group.
func (s *siteConv) basicAuthDirective(d *node, args []string) {
	a := dropStar(args)
	if (len(a) > 0 && a[0] != "bcrypt") || s.basicAuth != nil {
		s.ok = false
		return
	}
	g := &models.BasicAuthGroup{Name: "Imported: " + s.sourceName, SourceType: "inline"}
	for _, ch := range d.children {
		if len(ch.tokens) != 2 {
			s.ok = false
			return
		}
		hash := ch.tokens[1]
		if !strings.HasPrefix(hash, "$2") {
			b, err := base64.StdEncoding.DecodeString(hash)
			if err != nil || !strings.HasPrefix(string(b), "$2") {
				s.ok = false
				return
			}
			hash = string(b) // Caddy before 2.7 wrote bcrypt hashes base64-encoded
		}
		g.Users = append(g.Users, models.BasicAuthUser{Username: ch.tokens[0], PasswordHash: hash})
	}
	if len(g.Users) == 0 {
		s.ok = false
		return
	}
	s.basicAuth = g
	s.notes = append(s.notes, fmt.Sprintf("Basic auth users (%d) become the group %q.", len(g.Users), g.Name))
}

// pathsFor returns the path matchers a handler's matcher token stands for.
func (s *siteConv) pathsFor(tok string) ([]string, bool) {
	if strings.HasPrefix(tok, "/") {
		return []string{tok}, true
	}
	if strings.HasPrefix(tok, "@") {
		m, ok := s.matchers[tok]
		if !ok || m.complex || len(m.paths) == 0 {
			return nil, false
		}
		return m.paths, true
	}
	return nil, false
}

func (s *siteConv) reverseProxy(d *node, args []string) {
	if len(args) > 0 && (strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "@")) {
		paths, ok := s.pathsFor(args[0])
		if !ok {
			s.ok = false
			return
		}
		for _, p := range paths {
			r, ok := proxyRoute(p, args[1:], d, &s.notes)
			if !ok {
				s.ok = false
				return
			}
			s.routes = append(s.routes, r)
		}
		return
	}
	if s.h.DestHost != "" || s.h.Type == "static" {
		s.ok = false
		return
	}
	ups, ok := proxyTargets(dropStar(args), d)
	if !ok {
		s.ok = false
		return
	}
	s.h.Type = "reverse_proxy"
	s.h.DestScheme, s.h.DestHost, s.h.DestPort = joinUpstreams(ups)
	s.h.WebSocket = true
	if !proxySubdirectives(d, &s.h.ProxyHeaders, &s.h.LoadBalance, &s.h.Health, &s.notes) {
		s.ok = false
	}
}

func proxyTargets(args []string, d *node) ([]upstream, bool) {
	targets := append([]string{}, args...)
	for _, ch := range d.children {
		if len(ch.tokens) > 1 && ch.tokens[0] == "to" {
			targets = append(targets, ch.tokens[1:]...)
		}
	}
	var ups []upstream
	for _, t := range targets {
		u, ok := parseUpstream(t)
		if !ok {
			return nil, false
		}
		ups = append(ups, u)
	}
	return ups, len(ups) > 0
}

// handle, handle_path and route: with a path they become routes, without one their
// directives apply to the host.
func (s *siteConv) handle(kind string, d *node, args []string) {
	if len(args) == 0 {
		if kind == "handle_path" {
			s.ok = false
			return
		}
		for _, ch := range d.children {
			if len(ch.tokens) > 0 && strings.HasPrefix(ch.tokens[0], "@") {
				s.ok = false // matchers scoped to the block
				return
			}
		}
		for _, ch := range d.children {
			s.directive(ch)
		}
		return
	}
	paths, ok := s.pathsFor(args[0])
	if len(args) != 1 || !ok {
		s.ok = false
		return
	}
	for _, p := range paths {
		r, ok := s.routeFromBlock(p, d.children)
		if !ok {
			s.ok = false
			return
		}
		if kind == "handle_path" {
			r.StripPrefix = strings.TrimSuffix(strings.TrimSuffix(p, "*"), "/")
		}
		s.routes = append(s.routes, r)
	}
}

// routeFromBlock converts a handle block's body into a route: a proxy, static files, or
// (for anything else without its own named matchers) a custom route with the body as
// its code.
func (s *siteConv) routeFromBlock(path string, body []*node) (models.Route, bool) {
	r := models.Route{PathMatcher: path, ProxyHeaders: defaultHeaders()}
	custom := false
	for _, ch := range body {
		if len(ch.tokens) == 0 {
			continue
		}
		if strings.HasPrefix(ch.tokens[0], "@") {
			return r, false // named matchers can't live in a route's code
		}
		switch ch.tokens[0] {
		case "reverse_proxy":
			a := dropStar(ch.tokens[1:])
			if r.Type != "" || (len(a) > 0 && (strings.HasPrefix(a[0], "@") || strings.HasPrefix(a[0], "/"))) {
				custom = true
				continue
			}
			ups, ok := proxyTargets(a, ch)
			if !ok {
				custom = true
				continue
			}
			r.Type = "reverse_proxy"
			r.DestScheme, r.DestHost, r.DestPort = joinUpstreams(ups)
			r.WebSocket = true
			var lb models.LoadBalance
			var hh models.HostHealth
			if !proxySubdirectives(ch, &r.ProxyHeaders, &lb, &hh, &s.notes) {
				custom = true
			}
			if lb != (models.LoadBalance{}) {
				s.notes = append(s.notes, "Load balancing options on route "+path+" were dropped (routes use Caddy's defaults).")
			}
		case "root":
			a := dropStar(ch.tokens[1:])
			if len(a) != 1 {
				custom = true
				continue
			}
			r.RootDir = a[0]
		case "file_server":
			if r.Type == "reverse_proxy" {
				custom = true
				continue
			}
			r.Type = "static"
			if len(ch.tokens) == 2 && ch.tokens[1] == "browse" {
				r.BrowseEnabled = true
			} else if len(ch.tokens) > 1 {
				custom = true
			}
			for _, x := range ch.children {
				switch {
				case len(x.tokens) == 1 && x.tokens[0] == "browse":
					r.BrowseEnabled = true
				case len(x.tokens) == 2 && x.tokens[0] == "root":
					r.RootDir = x.tokens[1]
				default:
					custom = true
				}
			}
		case "uri":
			if len(ch.tokens) == 3 && ch.tokens[1] == "strip_prefix" {
				r.StripPrefix = ch.tokens[2]
				continue
			}
			custom = true
		case "encode":
		default:
			custom = true
		}
	}
	if custom || r.Type == "" {
		return models.Route{PathMatcher: path, Type: "custom", CustomConfig: strings.TrimRight(renderNodes(body, ""), "\n"), ProxyHeaders: defaultHeaders()}, true
	}
	return r, true
}

// splitWildcard turns "*.example.com { @a host a.example.com  handle @a { ... } }" into
// one host per handled name.
func splitWildcard(addrTokens []string, children []*node, ports []string, httpOnly bool) []Candidate {
	names, _, _ := siteAddresses(addrTokens)
	base := ""
	for _, n := range names {
		if strings.HasPrefix(n, "*.") {
			base = n[2:]
		}
	}
	if base == "" {
		return nil
	}
	hostMatchers := map[string][]string{}
	for _, d := range children {
		if len(d.tokens) > 0 && strings.HasPrefix(d.tokens[0], "@") {
			if m := parseMatcher(d); !m.complex && len(m.hosts) > 0 {
				hostMatchers[d.tokens[0]] = m.hosts
			}
		}
	}
	if len(hostMatchers) == 0 {
		return nil
	}
	isHostHandle := func(d *node) bool {
		return len(d.tokens) == 2 && (d.tokens[0] == "handle" || d.tokens[0] == "route") && hostMatchers[d.tokens[1]] != nil
	}
	var shared []*node // directives every split host keeps (tls, encode, header, log)
	var leftover []string
	for _, d := range children {
		if len(d.tokens) == 0 || strings.HasPrefix(d.tokens[0], "@") || isHostHandle(d) {
			continue
		}
		switch d.tokens[0] {
		case "tls", "encode", "header", "log":
			shared = append(shared, d)
		case "handle":
			if len(d.tokens) == 1 {
				leftover = append(leftover, "the fallback handle block")
				continue
			}
			leftover = append(leftover, strings.Join(d.tokens, " "))
		default:
			leftover = append(leftover, d.tokens[0])
		}
	}
	var out []Candidate
	for _, d := range children {
		if !isHostHandle(d) {
			continue
		}
		body := append(append([]*node{}, shared...), d.children...)
		c := convertSiteBody(hostMatchers[d.tokens[1]], ports, httpOnly, strings.Join(addrTokens, " ")+" > "+d.tokens[1], body)
		c.Notes = append(c.Notes, "Split out of the wildcard site "+strings.Join(addrTokens, " ")+". To share one *."+base+" certificate, add it under Certificates & TLS > Wildcards.")
		out = append(out, c)
	}
	if len(out) > 0 && len(leftover) > 0 {
		out[0].Notes = append(out[0].Notes, "Not imported from the wildcard site: "+strings.Join(leftover, ", ")+". Subdomains without a host get a 404 from CMDdy's wildcard block.")
	}
	return out
}

func names0(names, ports []string) string {
	if len(names) > 0 && names[0] != "" {
		return names[0]
	}
	if len(ports) > 0 {
		return "Port " + ports[0]
	}
	return "Imported site"
}

func dropStar(a []string) []string {
	if len(a) > 0 && a[0] == "*" {
		return a[1:]
	}
	return a
}

func proxyRoute(path string, args []string, d *node, notes *[]string) (models.Route, bool) {
	ups, ok := proxyTargets(args, d)
	if !ok {
		return models.Route{}, false
	}
	r := models.Route{PathMatcher: path, Type: "reverse_proxy", WebSocket: true, ProxyHeaders: defaultHeaders()}
	r.DestScheme, r.DestHost, r.DestPort = joinUpstreams(ups)
	var lb models.LoadBalance
	var hh models.HostHealth
	if !proxySubdirectives(d, &r.ProxyHeaders, &lb, &hh, notes) {
		return models.Route{}, false
	}
	return r, true
}

var forwardHeaders = map[string]func(*models.ProxyHeaders){
	"x-real-ip":          func(p *models.ProxyHeaders) { p.XRealIP = false },
	"x-forwarded-for":    func(p *models.ProxyHeaders) { p.XForwardedFor = false },
	"x-forwarded-proto":  func(p *models.ProxyHeaders) { p.XForwardedProto = false },
	"x-forwarded-host":   func(p *models.ProxyHeaders) { p.XForwardedHost = false },
	"x-forwarded-port":   func(p *models.ProxyHeaders) { p.XForwardedPort = false },
	"x-forwarded-prefix": func(p *models.ProxyHeaders) { p.XForwardedPref = false },
	"forwarded":          func(p *models.ProxyHeaders) { p.Forwarded = false },
	"host":               func(p *models.ProxyHeaders) { p.Host = false },
}

func addLine(dst *string, line string) {
	if *dst != "" {
		*dst += "\n"
	}
	*dst += line
}

// proxySubdirectives maps reverse_proxy options; it returns false for anything CMDdy
// can't express (the site then becomes a Custom block).
func proxySubdirectives(d *node, ph *models.ProxyHeaders, lb *models.LoadBalance, hh *models.HostHealth, notes *[]string) bool {
	plain := func(n string) bool { return n != "" && !strings.ContainsAny(n[:1], "+?>-") }
	for _, ch := range d.children {
		t := ch.tokens
		if len(t) == 0 {
			continue
		}
		switch t[0] {
		case "to", "flush_interval", "buffer_requests", "buffer_responses":
		case "header_up":
			switch {
			case len(t) == 3 && strings.EqualFold(t[1], "Host"):
				ph.Host, ph.HostValue = true, t[2]
			case len(t) == 2 && strings.HasPrefix(t[1], "-"):
				f, ok := forwardHeaders[strings.ToLower(t[1][1:])]
				if !ok {
					return false
				}
				f(ph)
			case len(t) >= 3 && forwardHeaders[strings.ToLower(t[1])] != nil:
				// The standard forwarding headers are on by default.
			case len(t) == 3 && plain(t[1]):
				addLine(&ph.Custom, t[1]+" "+quoteToken(t[2]))
			default:
				return false
			}
		case "header_down":
			switch {
			case len(t) == 3 && plain(t[1]):
				addLine(&ph.CustomDown, t[1]+" "+quoteToken(t[2]))
			case len(t) == 2 && strings.HasPrefix(t[1], "-"):
				addLine(&ph.CustomDown, t[1])
			default:
				return false
			}
		case "transport":
			if len(t) != 2 || t[1] != "http" {
				return false
			}
			for _, x := range ch.children {
				if len(x.tokens) == 0 {
					continue
				}
				switch x.tokens[0] {
				case "tls":
				case "tls_insecure_skip_verify":
					ph.TLSInsecureSkipVerify = true
				case "dial_timeout", "read_timeout", "write_timeout", "keepalive", "keepalive_idle_conns", "response_header_timeout", "read_buffer", "write_buffer":
					*notes = append(*notes, "transport "+strings.Join(x.tokens, " ")+" was dropped (Caddy's default is used).")
				default:
					return false
				}
			}
		case "stream_close_delay":
			if len(t) == 2 {
				ph.StreamCloseDelay = t[1]
			}
		case "lb_policy":
			if len(t) < 2 {
				return false
			}
			if _, ok := models.LBPolicies[t[1]]; !ok {
				return false
			}
			lb.Policy = t[1]
			if len(t) > 2 {
				lb.PolicyArg = t[2]
			}
		case "lb_retries", "max_fails":
			n, err := strconv.Atoi(strings.Join(t[1:], ""))
			if len(t) != 2 || err != nil {
				return false
			}
			if t[0] == "lb_retries" {
				lb.Retries = n
			} else {
				lb.MaxFails = n
			}
		case "lb_try_duration", "lb_try_interval", "fail_duration":
			if len(t) != 2 {
				return false
			}
			switch t[0] {
			case "lb_try_duration":
				lb.TryDuration = t[1]
			case "lb_try_interval":
				lb.TryInterval = t[1]
			default:
				lb.FailDur = t[1]
			}
		case "health_uri", "health_path":
			if len(t) == 2 {
				hh.Mode = "http"
				*notes = append(*notes, "The active health check ("+t[1]+") became CMDdy's HTTP health check; check its target on the Monitoring tab.")
			}
		case "health_interval", "health_timeout", "health_status", "health_port", "health_headers", "health_body", "unhealthy_status", "unhealthy_latency", "trusted_proxies":
			*notes = append(*notes, "reverse_proxy "+t[0]+" was dropped.")
		default:
			return false
		}
	}
	return true
}

// defaultHeaders matches the header set new hosts start with in the editor.
func defaultHeaders() models.ProxyHeaders {
	return models.ProxyHeaders{
		Host: true, HostValue: "{host}", XRealIP: true, XForwardedFor: true, XForwardedProto: true,
		XForwardedHost: true, XForwardedPort: true, XForwardedPref: true, Forwarded: true,
	}
}
