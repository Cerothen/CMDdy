package caddyfile

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Health checks run inside Caddy: HTTP checks become reverse_proxy health_* options and
// every forward-auth server gets one internal, health-checked proxy that all hosts using
// it go through. Caddy's error handling then shows the "backend down" and "sign-in
// unavailable" pages the moment Caddy finds no healthy upstream, without a reload or a
// switch from CMDdy.

// authInFlightVar is set while a request is with the sign-in server, so the error
// handler can tell a sign-in failure from a backend failure.
const authInFlightVar = "cmddy_auth_in_flight"

// healthPlan maps an upstream dial address to the Caddy health options checking it.
// Caddy reports health per address, so every reverse_proxy to an address that is
// checked somewhere carries the same options: one without them would report the
// address as healthy and hide the result.
type healthPlan struct {
	mu    sync.Mutex
	at    time.Time
	lines map[string][]string
}

var plans sync.Map // *Generator -> *healthPlan

func (g *Generator) plan() map[string][]string {
	v, _ := plans.LoadOrStore(g, &healthPlan{})
	p := v.(*healthPlan)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lines != nil && time.Since(p.at) < 2*time.Second {
		return p.lines
	}
	p.lines, p.at = g.buildPlan(), time.Now()
	return p.lines
}

func (g *Generator) buildPlan() map[string][]string {
	out := map[string][]string{}
	hosts, err := g.db.ListHosts()
	if err != nil {
		return out
	}
	gs := g.db.GetHealthSettings()
	add := func(c health.Config) {
		lines := health.CaddyLines(c)
		if len(lines) == 0 {
			return
		}
		for _, d := range c.Dials {
			if _, ok := out[strings.ToLower(d)]; !ok {
				out[strings.ToLower(d)] = lines
			}
		}
	}
	sort.SliceStable(hosts, func(i, j int) bool { return hosts[i].ID < hosts[j].ID })
	for i := range hosts {
		h := &hosts[i]
		if !h.Enabled || h.Type == "l4" {
			continue
		}
		add(health.Effective(h, gs))
	}
	for i := range hosts {
		h := &hosts[i]
		if !h.Enabled || h.Type == "l4" {
			continue
		}
		routes, err := g.db.ListEnabledRoutesByHost(h.ID)
		if err != nil {
			continue
		}
		for j := range routes {
			add(health.RouteConfig(h, &routes[j], gs))
		}
	}
	return out
}

// planLines returns the options of a check elsewhere on the same upstreams.
func (g *Generator) planLines(dials []string) []string {
	p := g.plan()
	for _, d := range dials {
		if l, ok := p[strings.ToLower(d)]; ok {
			return l
		}
	}
	return nil
}

// hostHealthLines are the health options of a host's reverse_proxy.
func (g *Generator) hostHealthLines(host *models.Host) []string {
	c := health.Effective(host, g.db.GetHealthSettings())
	if c.ByCaddy {
		return health.CaddyLines(c)
	}
	return g.planLines(health.Dials(host))
}

// routeHealthLines are the health options of a route's reverse_proxy. A route that
// inherits the parent's check gets none (no second probe). distinct reports that the
// route's upstreams must be written with "tcp/" dials: it has a check of its own on an
// address another handler checks, or it inherits on such an address, where a handler
// without the options would overwrite Caddy's per-address health result.
func (g *Generator) routeHealthLines(route *models.Route) (lines []string, distinct bool) {
	host, err := g.db.GetHost(route.HostID)
	if err != nil || host == nil {
		return nil, false
	}
	gs := g.db.GetHealthSettings()
	c := health.RouteConfig(host, route, gs)
	if c.ByCaddy {
		return health.CaddyLines(c), c.Distinct
	}
	pseudo := models.Host{Type: "reverse_proxy", DestScheme: route.DestScheme, DestHost: route.DestHost, DestPort: route.DestPort}
	return nil, g.planLines(health.Dials(&pseudo)) != nil
}

// distinctHosts prefixes each upstream host with "tcp/" (see health.DistinctDials).
func distinctHosts(hosts string) string {
	parts := parseCSV(hosts)
	for i, p := range parts {
		if !strings.HasPrefix(p, "tcp/") {
			parts[i] = "tcp/" + p
		}
	}
	return strings.Join(parts, ",")
}

// usesForwardAuth reports whether the host or one of its routes signs in through a
// forward-auth server.
func usesForwardAuth(host *models.Host, routes []models.Route) bool {
	if host.ForwardAuthID != nil && *host.ForwardAuthID > 0 {
		return true
	}
	for i := range routes {
		r := &routes[i]
		if r.ForwardAuthID != nil && *r.ForwardAuthID > 0 {
			return true
		}
		if r.Overrides() && r.Access.ForwardAuthID != nil && *r.Access.ForwardAuthID > 0 {
			return true
		}
	}
	return false
}

// authPageProvider picks the provider whose "sign-in unavailable" page the host shows.
func (g *Generator) authPageProvider(host *models.Host, routes []models.Route) *models.ForwardAuthProvider {
	ids := []*int64{host.ForwardAuthID}
	for i := range routes {
		ids = append(ids, routes[i].ForwardAuthID)
		if routes[i].Overrides() {
			ids = append(ids, routes[i].Access.ForwardAuthID)
		}
	}
	for _, id := range ids {
		if id != nil && *id > 0 {
			if fa, err := g.db.GetForwardAuth(*id); err == nil {
				return fa
			}
		}
	}
	return nil
}

// writeCrowdSecAbort closes the connection of a client with a CrowdSec ban decision
// (inside handle_errors; the bouncer reports blocks as errors in abort mode).
func writeCrowdSecAbort(buf *strings.Builder, in string) {
	buf.WriteString(in + "# CrowdSec ban decision: close the connection (Threat Blocking > CrowdSec response)\n")
	buf.WriteString(in + "@cmddy_crowdsec_abort vars crowdsec.remediation ban captcha\n")
	buf.WriteString(in + "log_append @cmddy_crowdsec_abort <cmddy_block crowdsec\n")
	buf.WriteString(in + "abort @cmddy_crowdsec_abort\n")
}

// writeErrorHandling writes the site's handle_errors block: the sign-in unavailable
// page while the forward-auth server is down, then the backend down page while Caddy
// has no healthy upstream for the host.
func (g *Generator) writeErrorHandling(buf *strings.Builder, host *models.Host, routes []models.Route, hl, in string) {
	gs := g.db.GetHealthSettings()
	auth := usesForwardAuth(host, routes)
	backend := health.CaddyPageFor(host, gs)
	glob, _ := g.db.GetGlobalSettings()
	csAbort := host.CrowdSecEnabled && g.feat().CrowdSec && crowdSecConfigured(glob) && crowdSecAbort(glob)
	pages := g.activeErrorPages()
	if !auth && !backend && !csAbort && len(pages) == 0 {
		return
	}
	dir := health.PageDir(g.dataDir)
	_ = os.MkdirAll(dir, 0o755)
	in2, in3 := in+"\t", in+"\t\t"
	serve := func(file string) {
		buf.WriteString(in3 + importPage503(dir, file, "30") + "\n")
	}
	pushSrc(buf, hl+" > Monitoring tab > Backend down page; sign-in unavailable page (Caddy health checks)")
	buf.WriteString(in + "handle_errors {\n")
	if csAbort {
		writeCrowdSecAbort(buf, in2)
	}
	if auth {
		buf.WriteString(in2 + "# The sign-in server is down (Caddy's health check of its internal proxy)\n")
		buf.WriteString(in2 + "@cmddy_auth_down vars " + authInFlightVar + " true\n")
		buf.WriteString(in2 + "handle @cmddy_auth_down {\n")
		fa := g.authPageProvider(host, routes)
		if fa != nil && health.AuthPageEnabledFor(fa, gs) {
			file := health.AuthCaddyPageFile(fa.ID)
			_ = writeIfChanged(filepath.Join(dir, file), health.RenderAuthPage(gs, time.Time{}))
			serve(file)
		} else {
			buf.WriteString(in3 + "respond \"Sign-in service temporarily unavailable\" 503\n")
		}
		buf.WriteString(in2 + "}\n")
	}
	if backend {
		file := health.CaddyPageFile(host.ID)
		_ = writeIfChanged(filepath.Join(dir, file), health.RenderPage(gs, host.Name, time.Time{}))
		buf.WriteString(in2 + "# No healthy upstream (Caddy's health check) or the backend didn't answer\n")
		buf.WriteString(in2 + "@cmddy_backend_down expression `{err.status_code} in [502, 503, 504]`\n")
		buf.WriteString(in2 + "handle @cmddy_backend_down {\n")
		serve(file)
		buf.WriteString(in2 + "}\n")
	}
	if len(pages) > 0 {
		popSrc(buf)
		pushSrc(buf, "Server Settings > Error Pages")
		var text strings.Builder
		writeErrorPages(&text, pages, csAbort, in2)
		if snippetSafe(text.String()) {
			buf.WriteString(in2 + "import " + errorPagesName(csAbort) + "\n")
		} else {
			buf.WriteString(text.String())
		}
	}
	buf.WriteString(in + "}\n")
	popSrc(buf)
}

func writeIfChanged(path, content string) error {
	if old, err := os.ReadFile(path); err == nil && string(old) == content {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// writeForwardAuth sends the request to the sign-in server through its internal proxy.
// The auth_in_flight flag stays set if the sign-in server can't answer, so the error
// handler shows the sign-in unavailable page instead of the backend down page.
func (g *Generator) writeForwardAuth(buf *strings.Builder, faID int64, bypassPaths, scopeID, indent string) error {
	fa, err := g.db.GetForwardAuth(faID)
	if err != nil {
		return fmt.Errorf("get forward auth %d: %w", faID, err)
	}
	_, upstream, _ := health.InternalAuthAddr(g.dataDir, fa.ID)
	up := quoteIfNeeded(upstream)
	// Paths the auth server itself serves through this site (login callbacks, outpost endpoints).
	if paths := parseList(fa.ProxyPaths); len(paths) > 0 {
		name := "@cmddy_auth_pass_" + scopeID
		buf.WriteString(fmt.Sprintf("%s%s path %s\n", indent, name, strings.Join(paths, " ")))
		buf.WriteString(fmt.Sprintf("%shandle %s {\n%s\treverse_proxy %s\n%s}\n", indent, name, indent, up, indent))
	}
	in := indent + "\t"
	matcher := ""
	bypasses := parseList(bypassPaths)
	if len(bypasses) > 0 {
		matcher = "@auth_" + scopeID
	}
	if matcher != "" {
		buf.WriteString(fmt.Sprintf("%s%s not path %s\n", indent, matcher, strings.Join(bypasses, " ")))
		buf.WriteString(indent + "log_append " + matcher + " cmddy_auth forward_auth\n")
	} else {
		buf.WriteString(indent + "log_append cmddy_auth forward_auth\n")
	}
	buf.WriteString(indent + "# Sign-in through " + sanitizeComment(fa.Name) + "'s internal proxy (Caddy checks the sign-in server there)\n")
	buf.WriteString(indent + "route {\n")
	buf.WriteString(in + "vars " + authInFlightVar + " true\n")
	if matcher != "" {
		buf.WriteString(fmt.Sprintf("%s%s_fa not path %s\n", in, matcher, strings.Join(bypasses, " ")))
		buf.WriteString(fmt.Sprintf("%sforward_auth %s_fa %s {\n", in, matcher, up))
	} else {
		buf.WriteString(fmt.Sprintf("%sforward_auth %s {\n", in, up))
	}
	if fa.AuthPath != "" {
		buf.WriteString(fmt.Sprintf("%s\turi %s\n", in, fa.AuthPath))
	}
	if headers := parseList(fa.TrustHeaders); len(headers) > 0 {
		buf.WriteString(fmt.Sprintf("%s\tcopy_headers %s\n", in, strings.Join(headers, " ")))
	}
	for _, l := range strings.Split(strings.ReplaceAll(fa.ExtraConfig, "\r\n", "\n"), "\n") {
		if l = strings.TrimRight(l, " \t"); strings.TrimSpace(l) != "" {
			buf.WriteString(in + "\t" + strings.TrimLeft(l, " \t") + "\n")
		}
	}
	if u := strings.TrimSpace(fa.LoginRedirect); u != "" {
		// Send visitors who are not signed in to the sign-in page instead of showing the 401.
		buf.WriteString(in + "\t@cmddy_fa_unauth status 401\n")
		buf.WriteString(in + "\thandle_response @cmddy_fa_unauth {\n" + in + "\t\tredir * " + quoteIfNeeded(u) + " 302\n" + in + "\t}\n")
	}
	// No healthy sign-in server (or it failed): an error, so handle_errors shows the page.
	buf.WriteString(in + "\t@cmddy_fa_unavailable status 502 503 504\n")
	buf.WriteString(in + "\thandle_response @cmddy_fa_unavailable {\n" + in + "\t\terror \"sign-in service unavailable\" 503\n" + in + "\t}\n")
	buf.WriteString(in + "}\n")
	buf.WriteString(in + "vars " + authInFlightVar + " false\n")
	buf.WriteString(indent + "}\n")
	if uh := userHeader(fa.TrustHeaders); uh != "" {
		buf.WriteString(indent + "log_append cmddy_user {http.request.header." + uh + "}\n")
	}
	return nil
}

// writeInternalAuthSites writes one internal proxy per forward-auth server. Every host
// using the server goes through it, so Caddy checks the server once and every host sees
// the same state. It listens on a Unix socket in <data>/run where the system supports
// them, otherwise on a loopback port.
func (g *Generator) writeInternalAuthSites(buf *strings.Builder) {
	fas, err := g.db.ListForwardAuths()
	if err != nil || len(fas) == 0 {
		return
	}
	gs := g.db.GetHealthSettings()
	if health.UnixSockets() {
		_ = os.MkdirAll(health.RunDir(g.dataDir), 0o700)
	}
	for i := range fas {
		fa := &fas[i]
		dial, tlsOn, ok := health.ProviderDial(fa)
		if !ok {
			buf.WriteString("# WARNING: forward auth " + sanitizeComment(fa.Name) + ": " + sanitizeComment(fa.URL) + " is not a usable address; its internal proxy is skipped\n\n")
			continue
		}
		bind, _, site := health.InternalAuthAddr(g.dataDir, fa.ID)
		buf.WriteString("# Internal proxy of the sign-in server " + sanitizeComment(fa.Name) + " (Access Control > Forward auth).\n")
		buf.WriteString("# Every host that uses it signs in through here, so Caddy checks the server once.\n")
		buf.WriteString(site + " {\n")
		buf.WriteString("\tbind " + quoteIfNeeded(bind) + "\n")
		buf.WriteString("\treverse_proxy " + quoteIfNeeded(dial) + " {\n")
		// Pass on what the host's forward_auth set, instead of this internal hop's values.
		for _, hdr := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"} {
			buf.WriteString("\t\theader_up " + hdr + " {http.request.header." + hdr + "}\n")
		}
		if tlsOn {
			buf.WriteString("\t\ttransport http {\n\t\t\ttls\n\t\t}\n")
		}
		for _, l := range health.ProviderLines(fa, gs) {
			buf.WriteString("\t\t" + l + "\n")
		}
		buf.WriteString("\t}\n")
		buf.WriteString("}\n\n")
	}
}

// SpliceDownPage adds a host's "backend down" page switch to a running Caddyfile, for
// a reload that shows the page without applying other unapplied changes. The switch
// goes at the top of the host's site block, found by its "# Host: ... (id N" comment
// and its address line. ok is false when the host or its block can't be found (for
// example when its addresses have unapplied changes) or the page is not enabled.
func (g *Generator) SpliceDownPage(running string, hostID int64) (string, bool) {
	host, err := g.db.GetHost(hostID)
	if err != nil || host == nil || !health.PageEnabledFor(host, g.db.GetHealthSettings()) {
		return "", false
	}
	if strings.Contains(running, health.PageFile(hostID)) {
		return running, true
	}
	gs, err := g.db.GetGlobalSettings()
	if err != nil {
		return "", false
	}
	siteLine := strings.Join(g.siteAddresses(host, g.forceHTTPS(host, gs)), ", ") + " {"
	marker := fmt.Sprintf("(id %d, type ", hostID)
	lines := strings.SplitAfter(running, "\n")
	found, top := false, 0
	for i, l := range lines {
		t := strings.TrimRight(l, "\r\n")
		if strings.HasPrefix(t, "# Host: ") && strings.Contains(t, marker) {
			found, top = true, i
			if i > 0 && strings.HasPrefix(lines[i-1], "# ==") {
				top = i - 1 // the comment's top bar
			}
			continue
		}
		if !found {
			continue
		}
		if strings.HasPrefix(t, "# Host: ") {
			return "", false // the next host: this one's block wasn't found
		}
		if t == siteLine {
			var block strings.Builder
			g.writeDownPage(&block, host, "\t")
			def := "" // the page's switch and handler are snippets, defined before the host
			if !strings.Contains(running, "("+snipPage503+") {") {
				def += page503Def() + "\n"
			}
			if !strings.Contains(running, "("+snipDownPage+") {") {
				def += pageSwitchDefs()[snipDownPage] + "\n"
			}
			out := strings.Join(lines[:top], "") + def + strings.Join(lines[top:i+1], "") + block.String() + strings.Join(lines[i+1:], "")
			return out, true
		}
	}
	return "", false
}
