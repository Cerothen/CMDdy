package caddyfile

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Layer 4 on ports that Caddy's HTTP server also uses.
//
// Two listeners can't bind the same TCP port, so an L4 host on a port that a site block
// already uses is written as a caddy-l4 listener wrapper of that HTTP server instead of
// a layer4 server: its matchers peek at each new connection first, and connections no
// L4 route claims continue to the HTTP/TLS handling as usual.

// httpPortsFromBody lists the TCP ports the site blocks of a rendered Caddyfile body
// listen on: explicit ports, the HTTPS port for hostnames (plus the HTTP port for
// Caddy's automatic redirect) and the HTTP port for http:// addresses. HTTPS ports are
// also listed as "udp/<port>": Caddy serves HTTP/3 (QUIC) there.
func httpPortsFromBody(body, hp, sp string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' || line[0] == '(' || line[0] == '{' || line[0] == '}' {
			continue
		}
		l := strings.TrimSpace(line)
		if !strings.HasSuffix(l, "{") {
			continue
		}
		for _, a := range strings.FieldsFunc(strings.TrimSuffix(l, "{"), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			scheme := ""
			if i := strings.Index(a, "://"); i >= 0 {
				scheme, a = strings.ToLower(a[:i]), a[i+3:]
			}
			if i := strings.IndexByte(a, '/'); i >= 0 {
				a = a[:i]
			}
			if host, p, err := net.SplitHostPort(a); err == nil && p != "" {
				out[p] = true
				if scheme == "https" || p == sp || (scheme == "" && host != "") {
					out["udp/"+p] = true
				}
				continue
			}
			switch scheme {
			case "http":
				out[hp] = true
			default:
				out[sp] = true
				out["udp/"+sp] = true
				out[hp] = true // automatic HTTP->HTTPS redirect
			}
		}
	}
	return out
}

// HTTPListenPorts returns the TCP ports Caddy's HTTP server listens on with the current
// configuration (what an L4 host must share through a listener wrapper).
func (g *Generator) HTTPListenPorts() map[string]bool {
	ctx, err := g.loadCtx()
	if err != nil {
		return map[string]bool{}
	}
	body, err := g.renderBody(ctx)
	if err != nil {
		return map[string]bool{}
	}
	hp, sp := g.mainPorts(ctx.gs)
	return httpPortsFromBody(body, hp, sp)
}

// L4CatchAll reports whether an L4 matcher claims every connection (or every TLS / HTTP
// connection), which on a port shared with HTTP hosts would take all their traffic.
func L4CatchAll(matcher, sni, alpn, regexPattern, custom string) bool {
	switch strings.ToLower(strings.TrimSpace(matcher)) {
	case "", "any":
		return true
	case "tls", "quic":
		return len(parseCSV(sni)) == 0
	case "http":
		return len(parseCSV(sni)) == 0
	case "regexp":
		return strings.TrimSpace(regexPattern) == ""
	case "custom":
		return strings.TrimSpace(custom) == ""
	}
	return false
}

// l4PortKeys returns an L4 host's ports as "443" (TCP) and "udp/443" (UDP).
func (g *Generator) l4PortKeys(h *models.Host) []string {
	hp, sp := g.mainPorts(nil)
	var out []string
	for _, a := range l4Listens(h, hp, sp) {
		out = append(out, strings.Replace(a, ":", "", 1))
	}
	return out
}

// L4SharedCatchAll returns the ports, shared with HTTP hosts, where an L4 host (or one of
// the given routes) would match every connection. ports may be nil to compute them.
func (g *Generator) L4SharedCatchAll(h *models.Host, routes []models.Route, ports map[string]bool) []string {
	if h == nil || h.Type != "l4" {
		return nil
	}
	catchAll := strings.TrimSpace(h.DestHost) != "" && L4CatchAll(h.L4Matcher, h.L4SNI, h.L4ALPN, h.L4RegexPattern, h.CustomConfig)
	for i := range routes {
		r := &routes[i]
		if !r.Disabled && strings.TrimSpace(r.DestHost) != "" && L4CatchAll(r.L4Matcher, r.L4SNI, r.L4ALPN, r.L4RegexPattern, r.CustomConfig) {
			catchAll = true
		}
	}
	if !catchAll {
		return nil
	}
	if ports == nil {
		ports = g.HTTPListenPorts()
	}
	var out []string
	for _, p := range g.l4PortKeys(h) {
		if ports[p] {
			out = append(out, strings.Replace(p, "udp/", "UDP ", 1))
		}
	}
	sort.Strings(out)
	return out
}

// writeL4HostRoutes writes one L4 host's routes (its own routes, then the host route).
func (g *Generator) writeL4HostRoutes(buf *strings.Builder, h *models.Host, in string) error {
	g.writeHostComment(buf, h, in)
	routes, err := g.db.ListEnabledRoutesByHost(h.ID)
	if err != nil {
		return err
	}
	// Each L4 host's text must stay inside its block (it sits in the global options).
	hb := &strings.Builder{}
	for i := range routes {
		r := &routes[i]
		g.writeL4Route(hb, h, fmt.Sprintf("h%d_r%d", h.ID, r.ID), r.L4Matcher, r.L4SNI, r.L4ALPN,
			r.L4RegexPattern, r.L4RegexCount, r.CustomConfig, r.DestHost, r.DestPort, r.L4ProxyProtocol, r.L4Protocol, in)
	}
	if h.DestHost != "" {
		g.writeL4Route(hb, h, fmt.Sprintf("h%d", h.ID), h.L4Matcher, h.L4SNI, h.L4ALPN,
			h.L4RegexPattern, h.L4RegexCount, h.CustomConfig, h.DestHost, h.DestPort, h.L4ProxyProtocol, h.L4Protocol, in)
	}
	if err := CheckSnippet(hb.String()); err != nil {
		return fmt.Errorf("L4 host %q was not written: %v. Check its fields and custom matcher", h.Name, err)
	}
	buf.WriteString(hb.String())
	return nil
}

// writeL4Wrapper writes the "layer4" listener wrapper for a port shared with HTTP hosts.
func (g *Generator) writeL4Wrapper(b *strings.Builder, port string, hosts []*models.Host, indent string) {
	b.WriteString(indent + "layer4 {\n")
	in := indent + "\t"
	for _, h := range hosts {
		if ps := g.L4SharedCatchAll(h, g.enabledRoutes(h), map[string]bool{port: true}); len(ps) > 0 {
			b.WriteString(in + "# WARNING: this host matches every connection, so HTTP hosts on port " + strings.Replace(port, "udp/", "UDP ", 1) + " receive none\n")
		}
		if err := g.writeL4HostRoutes(b, h, in); err != nil {
			b.WriteString(in + "# " + sanitizeComment(err.Error()) + "\n")
		}
	}
	b.WriteString(in + "# Connections no route above matches continue to Caddy's HTTP/TLS handling\n")
	b.WriteString(indent + "}\n")
}

func (g *Generator) enabledRoutes(h *models.Host) []models.Route {
	r, _ := g.db.ListEnabledRoutesByHost(h.ID)
	return r
}
