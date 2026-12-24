package caddyfile

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/opnsense"
)

// OPNsenseSelfHeader marks the answer the GUI host gives the firewall itself: OPNsense's
// port switch checks for it to know that Caddy serves the address.
const OPNsenseSelfHeader = "X-CMDdy-OPNsense"

// opnsenseSelfText tells people why they see no web GUI. Tailscale visitors get here: by
// default it opens connections to the LAN address from the firewall itself.
const opnsenseSelfText = "The OPNsense web GUI is not shown to connections made by the firewall itself. " +
	"Tailscale does that for the LAN address: open the firewall's Tailscale address instead, or use the web GUI port."

// SetOPNsense hands over the web port settings made in OPNsense (nil = none). They fix
// Caddy's main ports and add the host in front of the OPNsense web GUI.
func (g *Generator) SetOPNsense(w *opnsense.WebPorts) { g.opnsense = w }

// OPNsense returns the web port settings made in OPNsense, or nil.
func (g *Generator) OPNsense() *opnsense.WebPorts { return g.opnsense }

// OPNsenseAddress reports whether a host name is an address the OPNsense GUI host answers on.
func (g *Generator) OPNsenseAddress(name string) bool {
	if g.opnsense == nil {
		return false
	}
	if ap, err := netip.ParseAddrPort(name); err == nil {
		name = ap.Addr().String()
	}
	a, err := netip.ParseAddr(strings.Trim(name, "[]"))
	if err != nil {
		return false
	}
	for _, x := range g.opnsense.GUI.Addresses {
		if x == a.Unmap() {
			return true
		}
	}
	return false
}

// writeOPNsenseSites writes the sites that show the OPNsense web GUI on the firewall's LAN
// addresses. They share Caddy's listeners with every other site, because a listener of
// their own on the LAN address would hide the other sites there. So each request is
// checked instead: the visitor must have connected to that LAN address and come from a LAN
// network. Requests from the firewall itself (a tunnel or another proxy) are refused too.
func (g *Generator) writeOPNsenseSites(buf *strings.Builder, hosts []models.Host) {
	w := g.opnsense
	if w == nil || len(w.GUI.Networks) == 0 {
		return
	}
	taken := map[string]bool{}
	for i := range hosts {
		for _, n := range siteNames(&hosts[i]) {
			if g.OPNsenseAddress(n) {
				taken[strings.Trim(n, "[]")] = true
			}
		}
	}
	var self, nets []string
	for _, a := range w.GUI.Addresses {
		self = append(self, a.String())
	}
	for _, n := range w.GUI.Networks {
		nets = append(nets, n.String())
	}
	_, sp := g.mainPorts(nil)
	for _, a := range w.GUI.Addresses {
		if taken[a.String()] {
			buf.WriteString("# WARNING: the OPNsense web GUI is not served on " + a.String() + ": another host uses that address\n\n")
			continue
		}
		site := a.String()
		if a.Is6() {
			site = "[" + site + "]"
		}
		match := "\t@cmddy_opnsense_lan {\n" +
			"\t\tvars {http.request.local.host} " + a.String() + "\n" +
			"\t\tremote_ip " + strings.Join(nets, " ") + "\n" +
			"\t\tnot remote_ip " + strings.Join(self, " ") + "\n\t}\n"
		httpsURL := "https://" + site
		if sp != "443" {
			httpsURL += ":" + sp
		}
		var show strings.Builder
		show.WriteString(match)
		show.WriteString("\thandle @cmddy_opnsense_lan {\n")
		if g.feat().RateLimit {
			// Slows password guessing. OPNsense's own login lockout does the blocking.
			show.WriteString("\t\trate_limit {\n\t\t\tzone cmddy_opnsense_login {\n" +
				"\t\t\t\tmatch {\n\t\t\t\t\tmethod POST\n\t\t\t\t\tpath / /index.php\n\t\t\t\t}\n" +
				"\t\t\t\tkey {http.request.remote.host}\n\t\t\t\tevents 10\n\t\t\t\twindow 60s\n\t\t\t}\n\t\t}\n")
		}
		fmt.Fprintf(&show, "\t\treverse_proxy %s://127.0.0.1:%d {\n", w.GUI.Scheme, w.GUI.Port)
		// Always the address that connected: Trusted Proxies must not let a visitor pick one.
		show.WriteString("\t\t\theader_up X-Forwarded-For {http.request.remote.host}\n")
		if w.GUI.Scheme == "https" {
			show.WriteString("\t\t\ttransport http {\n\t\t\t\ttls_insecure_skip_verify\n\t\t\t}\n")
		}
		show.WriteString("\t\t}\n\t}\n")
		show.WriteString("\t@cmddy_opnsense_self {\n\t\tvars {http.request.local.host} " + a.String() + "\n" +
			"\t\tremote_ip " + a.String() + "\n\t}\n")
		show.WriteString("\thandle @cmddy_opnsense_self {\n\t\theader " + OPNsenseSelfHeader + " gui\n\t\trespond \"" + opnsenseSelfText + "\" 403\n\t}\n")
		show.WriteString("\thandle {\n\t\tabort\n\t}\n")
		buf.WriteString("# OPNsense web GUI, for the LAN only (set in OPNsense: Services > CMDdy)\n")
		buf.WriteString("https://" + site + " {\n\ttls internal\n" + show.String())
		// With client certificates on any site Caddy wants the server name to match the
		// host, but browsers send none for an IP address: go to the GUI's own port then.
		buf.WriteString("\thandle_errors 421 {\n\t\theader @cmddy_opnsense_self " + OPNsenseSelfHeader + " gui\n")
		fmt.Fprintf(buf, "\t\tredir @cmddy_opnsense_lan %s://%s:%d{http.request.orig_uri} 302\n\t}\n", w.GUI.Scheme, site, w.GUI.Port)
		buf.WriteString("}\n")
		if w.GUI.Scheme == "http" {
			// The GUI itself doesn't insist on HTTPS, so port 80 shows it too.
			buf.WriteString("http://" + site + " {\n" + show.String() + "}\n\n")
			continue
		}
		buf.WriteString("http://" + site + " {\n" + match)
		buf.WriteString("\thandle @cmddy_opnsense_lan {\n\t\tredir " + httpsURL + "{uri} 302\n\t}\n")
		buf.WriteString("\thandle {\n\t\tabort\n\t}\n}\n\n")
	}
}
