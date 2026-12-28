package caddyfile

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/opnsense"
	"github.com/Cerothen/CMDdy/internal/threat"
)

// Generator builds a valid Caddyfile from database entries.
type Generator struct {
	db       *database.DB
	dataDir  string
	adminAPI string
	features func() (Features, bool)
	defHTTP  int
	defHTTPS int
	missing  missingCollector
	// protected: more paths sites may not serve (see protect.go).
	protected []string
	// askURL is CMDdy's on-demand TLS ask endpoint (internal/ondemand); "" = none.
	askURL string
	// opnsense: web port settings made in OPNsense (see opnsense.go); nil = none.
	opnsense *opnsense.WebPorts
}

// SetOnDemandAsk sets the URL of the on-demand TLS ask endpoint.
func (g *Generator) SetOnDemandAsk(url string) { g.askURL = url }

// ConfigLine represents a single line in the rendered host Caddyfile preview,
// including metadata for interactive line-level custom code injection.
type ConfigLine struct {
	Number        int    `json:"number"`
	Content       string `json:"content"`
	InsertIndex   int    `json:"insert_index"`
	Anchor        string `json:"anchor,omitempty"`
	CustomBlockID int64  `json:"custom_block_id,omitempty"`
	IsMarker      bool   `json:"is_marker,omitempty"`
	// Source says which setting produced the line.
	Source string `json:"source,omitempty"`
	// Outside marks custom code that sits outside the host's block and is not used.
	Outside bool `json:"outside,omitempty"`
	// RouteID: the line is part of this route's block (route code is edited there).
	RouteID int64 `json:"route_id,omitempty"`
	// RouteIndex: insert position counted inside the route block (-1 = none).
	RouteIndex int `json:"route_index,omitempty"`
	// RouteCode marks lines of a route's own custom code.
	RouteCode bool `json:"route_code,omitempty"`
}

var acmeURLs = map[string]string{
	"production": "https://acme-v02.api.letsencrypt.org/directory",
	"staging":    "https://acme-staging-v02.api.letsencrypt.org/directory",
	"zerossl":    "https://acme.zerossl.com/v2/DV90",
}

var nonSlugRe = regexp.MustCompile(`[^a-z0-9_]+`)

// privateRangesL4 mirrors Caddy's HTTP "private_ranges" shorthand for layer4 matchers.
const privateRangesL4 = "127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 ::1/128 fc00::/7 fe80::/10"

// lanNoLoopback is the LAN without loopback: while the SSH tunnel is on, internet visitors
// arrive from 127.0.0.1, so loopback can't count as the LAN.
const lanNoLoopback = "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 fc00::/7 fe80::/10"

// tunnelOn reports whether the SSH reverse tunnel is enabled.
func (g *Generator) tunnelOn() bool {
	if g.db == nil {
		return false
	}
	return g.db.GetTunnelSettings().Enabled
}

// lanRanges is the remote_ip argument for "LAN only" rules.
func (g *Generator) lanRanges() string {
	if g.tunnelOn() {
		return lanNoLoopback
	}
	return "private_ranges"
}

// lanRangesL4 is lanRanges for layer4 matchers.
func (g *Generator) lanRangesL4() string {
	if g.tunnelOn() {
		return lanNoLoopback
	}
	return privateRangesL4
}

// L4Matchers lists the caddy-l4 protocol matchers supported by the generator.
var L4Matchers = []string{
	"any", "tls", "quic", "http", "ssh", "rdp", "postgres", "openvpn", "wireguard", "dns",
	"socks4", "socks5", "xmpp", "winbox", "proxy_protocol", "regexp", "custom",
}

// New creates a new Caddyfile generator.
func New(db *database.DB, dataDir string, adminAPI ...string) *Generator {
	api := ""
	if len(adminAPI) > 0 {
		api = adminAPI[0]
	}
	return &Generator{db: db, dataDir: dataDir, adminAPI: api}
}

// CaddyfilePath returns the path of the bootstrap Caddyfile Caddy starts from.
func (g *Generator) CaddyfilePath() string {
	return filepath.Join(g.dataDir, "Caddyfile")
}

type renderCtx struct {
	tls      *models.TLSConfig
	gs       *models.GlobalSettings
	http     []models.Host
	l4       []models.Host
	groups   map[int64]*models.BasicAuthGroup
	bareUsed map[string]bool // bare ":port" addresses used by HTTP hosts
}

func (g *Generator) loadCtx() (*renderCtx, error) {
	tc, err := g.db.GetTLSConfig()
	if err != nil {
		return nil, fmt.Errorf("get tls config: %w", err)
	}
	gs, err := g.db.GetGlobalSettings()
	if err != nil {
		gs = &models.GlobalSettings{UnknownHostAction: "none"}
	}
	hosts, err := g.db.ListHosts()
	if err != nil {
		return nil, fmt.Errorf("list hosts: %w", err)
	}
	enabled := filterEnabled(hosts)
	sort.SliceStable(enabled, func(i, j int) bool {
		if enabled[i].SortOrder != enabled[j].SortOrder {
			return enabled[i].SortOrder < enabled[j].SortOrder
		}
		return enabled[i].ID < enabled[j].ID
	})
	ctx := &renderCtx{tls: tc, gs: gs, groups: map[int64]*models.BasicAuthGroup{}, bareUsed: map[string]bool{}}
	for _, h := range enabled {
		if models.LinkedHostType(h.Type) && len(siteNames(&h)) == 0 {
			continue // no hostname yet: it would otherwise answer every request on its ports
		}
		if h.Type == "l4" {
			ctx.l4 = append(ctx.l4, h)
		} else {
			ctx.http = append(ctx.http, h)
		}
	}
	if groups, err := g.db.ListBasicAuthGroups(); err == nil {
		for i := range groups {
			grp := groups[i]
			ctx.groups[grp.ID] = &grp
		}
	}
	for i := range ctx.http {
		for _, a := range g.siteAddresses(&ctx.http[i], g.forceHTTPS(&ctx.http[i], gs)) {
			if strings.HasPrefix(a, ":") {
				ctx.bareUsed[a] = true
			}
		}
	}
	return ctx, nil
}

// Render builds the complete Caddyfile without writing it to disk.
func (g *Generator) Render() (string, error) {
	ctx, err := g.loadCtx()
	if err != nil {
		return "", err
	}

	body, err := g.renderBody(ctx)
	if err != nil {
		return "", err
	}
	hp, sp := g.mainPorts(ctx.gs)

	var buf strings.Builder
	buf.WriteString("# Generated by CMDdy. Manual edits are overwritten on the next apply.\n\n")

	// 1. Global options (admin, ACME, per-port listener wrappers, layer4 servers). Written
	// after the site blocks are known: L4 hosts on their ports become listener wrappers.
	g.writeGlobalOptions(&buf, ctx.tls, ctx.gs, ctx.http, ctx.l4, httpPortsFromBody(body, hp, sp))
	buf.WriteString(body)
	return buf.String(), nil
}

// renderBody renders everything after the global options: snippets and site blocks.
func (g *Generator) renderBody(ctx *renderCtx) (string, error) {
	var buf strings.Builder

	// 2. Reusable Basic Auth snippets (only for groups that are referenced)
	used := map[int64]bool{}
	for _, h := range ctx.http {
		for _, id := range g.basicAuthGroupsOf(&h) {
			used[id] = true
		}
	}
	ids := make([]int64, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		if grp, ok := ctx.groups[id]; ok {
			g.writeBasicAuthSnippet(&buf, grp)
		}
	}

	// 3. HTTP/HTTPS site blocks in the exact configured order (shared snippets they
	// import are written before them, once the blocks are known)
	snippets := buf.Len()
	for i := range ctx.http {
		host := ctx.http[i]
		block, err := g.renderHostWithCustomBlocks(&host, ctx.gs)
		if err != nil {
			return "", fmt.Errorf("write host %q: %w", host.Name, err)
		}
		buf.WriteString(g.hostSnippetDefs(&host, block))
		buf.WriteString(block)
		if !strings.HasSuffix(block, "\n") {
			buf.WriteString("\n")
		}
		buf.WriteString("\n")
	}

	// 3b. caddy-security sign-in portals on their own hostnames
	usedNames := map[string]bool{}
	for i := range ctx.http {
		for _, n := range siteNames(&ctx.http[i]) {
			usedNames[strings.ToLower(n)] = true
		}
	}
	g.writeSecurityPortalSites(&buf, g.db.GetSecurityConfig(), usedNames)

	// 3b1. The OPNsense web GUI on the firewall's LAN addresses
	g.writeOPNsenseSites(&buf, ctx.http)

	// 3b2. Internal proxies of the forward-auth servers (health-checked once by Caddy)
	g.writeInternalAuthSites(&buf)

	// 4. Wildcard certificate site blocks (*.domain via DNS-01)
	g.writeWildcardSites(&buf, g.planWildcards(ctx.tls, ctx.http, usedNames), ctx.gs)

	// 5. Unknown host catch-all block
	g.writeUnknownHostBlock(&buf, ctx.gs, ctx.bareUsed)

	out := buf.String()
	return out[:snippets] + g.sharedSnippetDefs(out[snippets:]) + out[snippets:], nil
}

// Generate builds the complete Caddyfile and returns it. It is never written to disk:
// Caddy gets it through the admin API (see BootstrapCaddyfile).
func (g *Generator) Generate() (string, error) {
	return g.Render()
}

// BootstrapCaddyfile is the only Caddyfile written to disk (CaddyfilePath). Caddy starts
// from it with just the admin API open; CMDdy then loads the real configuration through
// the admin API, so the passwords and keys in it exist only in the database and in
// Caddy's memory. persist_config off stops Caddy from saving loaded configs (autosave.json).
func (g *Generator) BootstrapCaddyfile() string {
	var b strings.Builder
	b.WriteString("# Written by CMDdy. Caddy starts from this file only to open its admin API;\n")
	b.WriteString("# CMDdy then loads the configuration through the admin API (it is kept in CMDdy's database).\n")
	b.WriteString("{\n")
	if l := g.AdminLine(); l != "" {
		b.WriteString(l + "\n")
	}
	b.WriteString("\tpersist_config off\n")
	b.WriteString("}\n")
	return b.String()
}

// GenerateHostPreview generates the Caddyfile for a single host (used for preview and per-host export),
// including any global options and snippets the host depends on.
func (g *Generator) GenerateHostPreview(hostID int64) (string, error) {
	host, err := g.db.GetHost(hostID)
	if err != nil {
		return "", fmt.Errorf("get host %d: %w", hostID, err)
	}
	gs, err := g.db.GetGlobalSettings()
	if err != nil {
		gs = &models.GlobalSettings{}
	}

	if host.Type == "l4" {
		var l4 strings.Builder
		wrapped, err := g.writeL4Servers(&l4, []models.Host{*host}, "\t\t", g.HTTPListenPorts())
		if err != nil {
			return "", err
		}
		var buf strings.Builder
		buf.WriteString("{\n")
		buf.WriteString(strings.Join(g.serverWrapperBlocks(nil, gs, wrapped), "\n"))
		if len(wrapped) > 0 {
			buf.WriteString("\n")
		}
		if l4.Len() > 0 {
			buf.WriteString("\tlayer4 {\n" + l4.String() + "\t}\n")
		}
		buf.WriteString("}\n")
		return buf.String(), nil
	}

	var prefix strings.Builder
	if ports := g.httpRedirectPorts([]models.Host{*host}, gs); len(ports) > 0 {
		prefix.WriteString("{\n")
		for _, p := range ports {
			prefix.WriteString(fmt.Sprintf("\tservers :%s {\n\t\tlistener_wrappers {\n\t\t\thttp_redirect\n\t\t\ttls\n\t\t}\n\t}\n", p))
		}
		prefix.WriteString("}\n\n")
	}
	for _, id := range g.basicAuthGroupsOf(host) {
		if grp, err := g.db.GetBasicAuthGroup(id); err == nil {
			g.writeBasicAuthSnippet(&prefix, grp)
		}
	}
	body, err := g.renderHostWithCustomBlocks(host, gs)
	if err != nil {
		return "", err
	}
	own := g.hostSnippetDefs(host, body)
	return prefix.String() + g.sharedSnippetDefs(own+body) + own + body, nil
}

// GetLineMap returns the numbered lines of the host's generated Caddyfile along with
// insertion indices and custom block metadata for interactive line-level editing.
func (g *Generator) GetLineMap(hostID int64) ([]ConfigLine, error) {
	host, err := g.db.GetHost(hostID)
	if err != nil {
		return nil, fmt.Errorf("get host %d: %w", hostID, err)
	}
	gs, err := g.db.GetGlobalSettings()
	if err != nil {
		gs = &models.GlobalSettings{}
	}

	if host.Type == "l4" {
		// L4 servers live inside the global options block; custom injection is not supported there.
		preview, err := g.GenerateHostPreview(hostID)
		if err != nil {
			return nil, err
		}
		var out []ConfigLine
		for i, l := range splitNonEmptyTrailing(preview) {
			src := hostLabel(host) + " > General and L4 Matching tabs (L4 hosts are written inside the global layer4 options)"
			if t := strings.TrimSpace(l); t == "{" || t == "}" || t == "layer4 {" {
				src = "CMDdy (global options block that holds every L4 host)"
			}
			out = append(out, ConfigLine{Number: i + 1, Content: l, InsertIndex: -1, Source: src})
		}
		return out, nil
	}

	baseStr, srcs, err := g.renderHostBaseSrc(host, gs)
	if err != nil {
		return nil, err
	}
	baseLines := splitNonEmptyTrailing(baseStr)
	lo, hi, inRange := hostInsertRange(baseLines)

	customBlocks, err := g.db.GetCustomBlocksByHost(hostID)
	if err != nil {
		return nil, fmt.Errorf("get custom blocks: %w", err)
	}
	ranges := g.routeRanges(host, baseLines, srcs)
	byIndex := groupCustomBlocks(placeBlocks(customBlocks, ranges), len(baseLines))
	cbSrc := hostLabel(host) + " > Advanced (Code) tab > custom code"

	var result []ConfigLine
	lineNum := 1
	appendBlocks := func(idx int) {
		outside := !inRange || idx < lo || idx > hi
		for _, cb := range byIndex[idx] {
			indent := detectIndent(baseLines, idx)
			src := cbSrc
			rid := routeOf(cb)
			isRoute := rid != 0
			if isRoute {
				src = "Route > Advanced (Code) tab > route code (edit it in the route)"
			} else if r, ok := inRouteRange(ranges, idx-1); ok {
				rid = r // older host code placed inside a route block
			}
			if outside {
				src = cbSrc + " (outside the host block: not used, move or remove it)"
			}
			result = append(result, ConfigLine{Number: lineNum, Content: fmt.Sprintf("%s# CC_ANCHOR:%s", indent, sanitizeComment(cb.AnchorRef)),
				InsertIndex: -1, Anchor: cb.AnchorRef, CustomBlockID: cb.ID, IsMarker: true, Source: src, Outside: outside,
				RouteID: rid, RouteIndex: -1, RouteCode: isRoute})
			lineNum++
			for _, rawLine := range strings.Split(strings.TrimRight(cb.Content, "\r\n"), "\n") {
				trimmed := strings.TrimRight(rawLine, " \t\r")
				content := ""
				if trimmed != "" {
					content = indent + trimmed
					if outside {
						content = indent + "# " + trimmed
					}
				}
				result = append(result, ConfigLine{Number: lineNum, Content: content, InsertIndex: -1, Anchor: cb.AnchorRef, CustomBlockID: cb.ID, Source: src, Outside: outside,
					RouteID: rid, RouteIndex: -1, RouteCode: isRoute})
				lineNum++
			}
			result = append(result, ConfigLine{Number: lineNum, Content: fmt.Sprintf("%s# /CC_ANCHOR:%s", indent, sanitizeComment(cb.AnchorRef)),
				InsertIndex: -1, Anchor: cb.AnchorRef, CustomBlockID: cb.ID, IsMarker: true, Source: src, Outside: outside,
				RouteID: rid, RouteIndex: -1, RouteCode: isRoute})
			lineNum++
		}
	}
	appendBlocks(0)
	for i, line := range baseLines {
		ins := i + 1
		if !inRange || ins < lo || ins > hi {
			ins = -1 // custom code may only go inside the host's own block
		}
		src := ""
		if i < len(srcs) {
			src = srcs[i]
		}
		cl := ConfigLine{Number: lineNum, Content: line, InsertIndex: ins, Source: src, RouteIndex: -1}
		for id, r := range ranges {
			if i >= r[0] && i <= r[1] {
				cl.RouteID = id
				if i < r[1] {
					cl.InsertIndex = -1 // route lines take code only in the route's own editor
					cl.RouteIndex = i - r[0] + 1
				}
			}
		}
		result = append(result, cl)
		lineNum++
		appendBlocks(i + 1)
	}
	return result, nil
}

// CustomInsertAllowed reports whether custom code may be inserted after base line idx of a
// host: only inside the host's own site block (L4 hosts take no custom code).
func (g *Generator) CustomInsertAllowed(hostID int64, idx int) bool {
	host, err := g.db.GetHost(hostID)
	if err != nil || host.Type == "l4" {
		return false
	}
	gs, err := g.db.GetGlobalSettings()
	if err != nil {
		gs = &models.GlobalSettings{}
	}
	base, srcs, err := g.renderHostBaseSrc(host, gs)
	if err != nil {
		return false
	}
	lines := splitNonEmptyTrailing(base)
	lo, hi, ok := hostInsertRange(lines)
	if _, inRoute := inRouteRange(g.routeRanges(host, lines, srcs), idx-1); inRoute {
		return false // route blocks take code only in the route's own Advanced (Code) tab
	}
	return ok && idx >= lo && idx <= hi
}

func (g *Generator) renderHostWithCustomBlocks(host *models.Host, gs *models.GlobalSettings) (string, error) {
	text, err := g.renderHostWithCustomBlocksRaw(host, gs)
	if err != nil {
		return "", err
	}
	if err := checkHostText(text, g.hostAllowedAddrs(host, gs)); err != nil {
		return "", fmt.Errorf("host %q was not written: %v. Check its fields (hostnames, targets, paths) and custom code", host.Name, err)
	}
	// Custom code may not split the host into several site blocks (for example "}" then
	// "example.com {" just before the host's closing brace): the top-level blocks must be
	// exactly the ones the host's fields produce.
	if base, err := g.renderHostBase(host, gs); err == nil {
		if a, b := siteHeaders(base), siteHeaders(text); strings.Join(a, "\n") != strings.Join(b, "\n") {
			return "", fmt.Errorf("host %q was not written: its custom code changes the host's site blocks (%d before, %d after); custom code must stay inside the host's block", host.Name, len(a), len(b))
		}
	}
	return text, nil
}

func (g *Generator) renderHostWithCustomBlocksRaw(host *models.Host, gs *models.GlobalSettings) (string, error) {
	baseStr, srcs, err := g.renderHostBaseSrc(host, gs)
	if err != nil {
		return "", err
	}
	baseLines := splitNonEmptyTrailing(baseStr)

	customBlocks, err := g.db.GetCustomBlocksByHost(host.ID)
	if err != nil {
		return "", fmt.Errorf("get custom blocks for host %d: %w", host.ID, err)
	}
	ranges := g.routeRanges(host, baseLines, srcs)
	customBlocks = placeBlocks(customBlocks, ranges)
	if len(customBlocks) == 0 {
		return baseStr, nil
	}

	byIndex := groupCustomBlocks(customBlocks, len(baseLines))
	lo, hi, inRange := hostInsertRange(baseLines)
	var out []string
	appendBlocks := func(idx int) {
		// Custom code only goes inside the host's own block, and only when its braces and
		// quotes balance; anything else is written as comments so it can't add a site.
		outside := !inRange || idx < lo || idx > hi
		for _, cb := range byIndex[idx] {
			indent := detectIndent(baseLines, idx)
			off := outside
			note := "outside the host block"
			if !off {
				if err := CheckSnippet(cb.Content); err != nil {
					off, note = true, err.Error()
				}
			}
			out = append(out, fmt.Sprintf("%s# CC_ANCHOR:%s", indent, sanitizeComment(cb.AnchorRef)))
			if off {
				out = append(out, fmt.Sprintf("%s# CMDdy: this custom code is not used (%s)", indent, sanitizeComment(note)))
			}
			for _, rawLine := range strings.Split(strings.TrimRight(cb.Content, "\r\n"), "\n") {
				trimmed := strings.TrimRight(rawLine, " \t\r")
				switch {
				case trimmed == "":
					out = append(out, "")
				case off:
					out = append(out, indent+"# "+trimmed)
				default:
					out = append(out, indent+trimmed)
				}
			}
			out = append(out, fmt.Sprintf("%s# /CC_ANCHOR:%s", indent, sanitizeComment(cb.AnchorRef)))
		}
	}
	appendBlocks(0)
	spans := map[int64][2]int{}
	for i, line := range baseLines {
		for id, r := range ranges {
			sp := spans[id]
			if i == r[0] {
				sp[0] = len(out)
			}
			if i == r[1] {
				sp[1] = len(out)
			}
			spans[id] = sp
		}
		out = append(out, line)
		appendBlocks(i + 1)
	}
	if err := checkRouteScopes(out, spans); err != nil {
		return "", fmt.Errorf("host %q was not written: %v", host.Name, err)
	}
	return strings.Join(out, "\n") + "\n", nil
}

func groupCustomBlocks(blocks []models.CustomBlock, maxIdx int) map[int][]models.CustomBlock {
	sorted := make([]models.CustomBlock, len(blocks))
	copy(sorted, blocks)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].LineIndex != sorted[j].LineIndex {
			return sorted[i].LineIndex < sorted[j].LineIndex
		}
		return sorted[i].ID < sorted[j].ID
	})
	byIndex := make(map[int][]models.CustomBlock)
	for _, cb := range sorted {
		idx := cb.LineIndex
		if idx < 0 {
			idx = 0
		}
		if idx > maxIdx {
			idx = maxIdx
		}
		byIndex[idx] = append(byIndex[idx], cb)
	}
	return byIndex
}

func detectIndent(baseLines []string, insertIdx int) string {
	if insertIdx > 0 && insertIdx <= len(baseLines) {
		prev := baseLines[insertIdx-1]
		if strings.HasSuffix(strings.TrimSpace(prev), "{") {
			return leadingWhitespace(prev) + "\t"
		}
		if ws := leadingWhitespace(prev); ws != "" {
			return ws
		}
	}
	if insertIdx >= 0 && insertIdx < len(baseLines) {
		if ws := leadingWhitespace(baseLines[insertIdx]); ws != "" {
			return ws
		}
	}
	return "\t"
}

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

func splitNonEmptyTrailing(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// ========== Global options ==========

func (g *Generator) forceHTTPS(host *models.Host, gs *models.GlobalSettings) bool {
	if host.Type == "l4" || host.TLSMode == "off" {
		return false
	}
	return host.ForceHTTPS || (gs != nil && gs.GlobalForceHTTPS)
}

// customPorts returns a host's extra HTTP listening ports with their scheme
// (https unless written as "http:8080").
func customPorts(h *models.Host) []models.PortSpec {
	var out []models.PortSpec
	for _, p := range models.ParsePortSpecs(h.CustomPorts) {
		if p.Scheme != "http" {
			p.Scheme = "https"
		}
		out = append(out, p)
	}
	return out
}

// customPortNumbers lists the extra ports of any scheme.
func customPortNumbers(h *models.Host) []string {
	var out []string
	for _, p := range models.ParsePortSpecs(h.CustomPorts) {
		out = append(out, p.Port)
	}
	return out
}

// httpRedirectPorts returns non-standard HTTPS ports where plain-HTTP requests should be
// redirected to HTTPS on the same port (Caddy's http_redirect listener wrapper).
func (g *Generator) httpRedirectPorts(hosts []models.Host, gs *models.GlobalSettings) []string {
	seen := map[string]bool{}
	var ports []string
	for i := range hosts {
		h := &hosts[i]
		if h.Type == "l4" || !g.forceHTTPS(h, gs) || len(siteNames(h)) == 0 {
			continue
		}
		for _, ps := range customPorts(h) {
			p := ps.Port
			if ps.Scheme == "http" {
				continue
			}
			if hp, sp := g.mainPorts(gs); p == hp || p == sp || seen[p] {
				continue
			}
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Strings(ports)
	return ports
}

// SetDefaultPorts sets the main ports used when Global Settings leave them at 0
// (from config.yaml: http_port / https_port; the OPNsense package uses 10080 / 10443).
func (g *Generator) SetDefaultPorts(httpPort, httpsPort int) {
	g.defHTTP, g.defHTTPS = httpPort, httpsPort
}

// DefaultPorts returns the installation's default main ports (config.yaml, else 80/443).
func (g *Generator) DefaultPorts() (int, int) {
	hp, sp := 80, 443
	if g.defHTTP > 0 {
		hp = g.defHTTP
	}
	if g.defHTTPS > 0 {
		sp = g.defHTTPS
	}
	return hp, sp
}

// mainPorts returns Caddy's main HTTP and HTTPS ports as strings.
func (g *Generator) mainPorts(gs *models.GlobalSettings) (string, string) {
	if gs == nil {
		gs, _ = g.db.GetGlobalSettings()
	}
	hp, sp := 80, 443
	if g.defHTTP > 0 {
		hp = g.defHTTP
	}
	if g.defHTTPS > 0 {
		sp = g.defHTTPS
	}
	if gs != nil && gs.HTTPPort > 0 {
		hp = gs.HTTPPort
	}
	if gs != nil && gs.HTTPSPort > 0 {
		sp = gs.HTTPSPort
	}
	if g.opnsense != nil {
		hp, sp = g.opnsense.HTTPPort, g.opnsense.HTTPSPort
	}
	return strconv.Itoa(hp), strconv.Itoa(sp)
}

// MainPorts reports Caddy's main HTTP and HTTPS ports.
func (g *Generator) MainPorts() (int, int) {
	hp, sp := g.mainPorts(nil)
	a, _ := strconv.Atoi(hp)
	b, _ := strconv.Atoi(sp)
	return a, b
}

// TunnelProxyMarker marks a servers block whose port accepts the SSH tunnel's PROXY header.
const TunnelProxyMarker = "# cmddy-tunnel-proxy-protocol"

var reTunnelProxyPort = regexp.MustCompile(`(?m)^\s*servers :(\d+) \{\s*\n\s*` + TunnelProxyMarker)

// TunnelProxyPorts returns the ports of a Caddyfile that accept the tunnel's PROXY header.
func TunnelProxyPorts(caddyfile string) map[int]bool {
	out := map[int]bool{}
	for _, m := range reTunnelProxyPort.FindAllStringSubmatch(caddyfile, -1) {
		if p, err := strconv.Atoi(m[1]); err == nil {
			out[p] = true
		}
	}
	return out
}

// tunnelProxyPorts: the HTTP listener ports the SSH tunnel's built-in client forwards to,
// when it passes visitors' addresses. Those ports accept a PROXY protocol header, but only
// from this machine (127.0.0.1 / ::1), so nobody else can claim another address.
func (g *Generator) tunnelProxyPorts(httpHosts []models.Host) map[string]bool {
	out := map[string]bool{}
	if g.db == nil {
		return out
	}
	ts := g.db.GetTunnelSettings()
	if !ts.PassesClientIP() {
		return out
	}
	listen := map[string]bool{}
	for i := range httpHosts {
		h := &httpHosts[i]
		if h.Type == "l4" || !h.Enabled {
			continue
		}
		hp, sp := g.mainPorts(nil)
		listen[hp] = true // Caddy's HTTP server (site or HTTPS redirect)
		if h.Port443 {
			listen[sp] = true
		}
		for _, p := range customPortNumbers(h) {
			listen[p] = true
		}
	}
	for _, f := range ts.Forwards {
		if !f.Loopback() {
			continue // UDP or another machine: no PROXY header
		}
		if p := strconv.Itoa(f.LocalPort); listen[p] {
			out[p] = true
		}
	}
	return out
}

// trustedProxiesLine is the servers option that makes Caddy believe X-Forwarded-For from
// the trusted upstream proxies ("" when none are set).
func trustedProxiesLine(gs *models.GlobalSettings) string {
	if gs == nil {
		return ""
	}
	var list []string
	for _, v := range models.SplitList(strings.ReplaceAll(gs.TrustedProxies, " ", "\n")) {
		// Only addresses reach the Caddyfile, whatever was stored.
		if _, _, err := net.ParseCIDR(v); err == nil || net.ParseIP(v) != nil || v == "private_ranges" {
			list = append(list, v)
		}
	}
	if len(list) == 0 {
		return ""
	}
	return "trusted_proxies static " + strings.Join(list, " ")
}

// serverLines are the options every servers block carries.
func (g *Generator) serverLines(gs *models.GlobalSettings) string {
	out := ""
	if tp := trustedProxiesLine(gs); tp != "" { // Settings > Caddy > Trusted Proxies
		out += "\t\t" + tp + "\n"
	}
	if g.db.SharedAgentInUse() {
		// A shared port agent picks the CMDdy by server name. Requests a browser sends for
		// another hostname on the same connection get 421, so it opens a new one.
		out += "\t\tstrict_sni_host on\n"
	}
	return out
}

// serverWrapperBlocks writes the per-port "servers" options: HTTP->HTTPS redirect on
// non-standard ports, and the PROXY protocol listener for ports the SSH tunnel feeds.
// l4 holds the L4 hosts written as a layer4 listener wrapper on ports shared with HTTP.
func (g *Generator) serverWrapperBlocks(httpHosts []models.Host, gs *models.GlobalSettings, l4 map[string][]*models.Host) []string {
	redirect := map[string]bool{}
	for _, p := range g.httpRedirectPorts(httpHosts, gs) {
		redirect[p] = true
	}
	proxy := g.tunnelProxyPorts(httpHosts)
	var ports []string
	for p := range redirect {
		ports = append(ports, p)
	}
	for p := range proxy {
		if !redirect[p] {
			ports = append(ports, p)
		}
	}
	seen := map[string]bool{}
	for k := range l4 {
		p := strings.TrimPrefix(k, "udp/") // "udp/<port>": UDP routes shared with HTTP/3
		if !redirect[p] && !proxy[p] && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Slice(ports, func(i, j int) bool {
		a, _ := strconv.Atoi(ports[i])
		b, _ := strconv.Atoi(ports[j])
		return a < b
	})
	var out []string
	for _, p := range ports {
		var b strings.Builder
		if redirect[p] {
			fmt.Fprintf(&b, "\t# Redirect plain HTTP to HTTPS on non-standard port %s\n", p)
		}
		if proxy[p] {
			fmt.Fprintf(&b, "\t# Port %s receives the SSH tunnel: visitors' addresses arrive in a PROXY header from this machine\n", p)
		}
		if len(l4[p]) > 0 || len(l4["udp/"+p]) > 0 {
			fmt.Fprintf(&b, "\t# Port %s is shared: layer 4 routes see each connection first, the rest goes to the HTTP sites\n", p)
		}
		fmt.Fprintf(&b, "\tservers :%s {\n", p)
		if proxy[p] {
			b.WriteString("\t\t" + TunnelProxyMarker + "\n")
		}
		b.WriteString("\t\tlistener_wrappers {\n")
		if proxy[p] {
			b.WriteString("\t\t\tproxy_protocol {\n\t\t\t\ttimeout 5s\n\t\t\t\tallow 127.0.0.1/32 ::1/128\n\t\t\t}\n")
		}
		if len(l4[p]) > 0 {
			g.writeL4Wrapper(&b, p, l4[p], "\t\t\t")
		}
		if redirect[p] {
			b.WriteString("\t\t\thttp_redirect\n")
		}
		b.WriteString("\t\t\ttls\n\t\t}\n")
		b.WriteString(g.serverLines(gs))
		if hs := l4["udp/"+p]; len(hs) > 0 {
			// UDP flows (HTTP/3 uses QUIC on this port) are matched the same way.
			b.WriteString("\t\tpacket_conn_wrappers {\n")
			g.writeL4Wrapper(&b, "udp/"+p, hs, "\t\t\t")
			b.WriteString("\t\t}\n")
		}
		b.WriteString("\t}")
		out = append(out, b.String())
	}
	return out
}

func (g *Generator) writeGlobalOptions(buf *strings.Builder, tc *models.TLSConfig, gs *models.GlobalSettings, httpHosts, l4Hosts []models.Host, httpPorts map[string]bool) {
	var opts []string

	if l := g.AdminLine(); l != "" {
		opts = append(opts, l)
	}
	// Configs come through the admin API: Caddy must not save them to disk (autosave.json).
	opts = append(opts, "\tpersist_config off")

	// Caddy's main HTTP / HTTPS ports, when they are not 80 and 443.
	if hp, sp := g.mainPorts(gs); hp != "80" || sp != "443" {
		opts = append(opts, "\thttp_port "+hp, "\thttps_port "+sp)
	}
	// Layer 4 hosts: on ports the HTTP sites also use they become listener wrappers.
	var l4Buf strings.Builder
	var wrapped map[string][]*models.Host
	if len(l4Hosts) > 0 && g.feat().L4 {
		wrapped, _ = g.writeL4Servers(&l4Buf, l4Hosts, "\t\t", httpPorts)
	}
	// Per-port server options must come before the catch-all servers block (first match wins).
	opts = append(opts, g.serverWrapperBlocks(httpHosts, gs, wrapped)...)
	if lines := g.serverLines(gs); lines != "" {
		// Repeated in each per-port block above.
		opts = append(opts, "\tservers {\n"+lines+"\t}")
	}
	// Prometheus metrics (per_host adds a host label used for per-site statistics).
	opts = append(opts, "\tmetrics {\n\t\tper_host\n\t}")

	// Certificates, ACME accounts and the local CA live inside the data directory.
	opts = append(opts, "\tstorage file_system "+quoteIfNeeded(filepath.ToSlash(g.StoragePath(gs))))
	publicACME := tc.PublicACME()
	if !publicACME {
		// No ACME email or DNS provider (or authority "local"): don't contact a public CA.
		opts = append(opts, "\t# Public certificates are off: set an ACME email in TLS & DNS-01 to use Let's Encrypt\n\tlocal_certs")
	}
	if publicACME && tc.AcmeEmail != "" {
		opts = append(opts, "\temail "+quoteIfNeeded(strings.TrimSpace(tc.AcmeEmail)))
	}
	// Renew earlier (or later) than Caddy's default of a third of the lifetime left. This
	// applies to every certificate Caddy manages: ACME, wildcards and the local CA's.
	if r := tc.RenewalWindowRatio; r > 0 && r < 1 {
		opts = append(opts, "\trenewal_window_ratio "+strconv.FormatFloat(r, 'f', -1, 64))
	}
	// DNS servers for TLS lookups (DNS-01 propagation checks) instead of the system's.
	if rs, err := models.NormalizeResolvers(tc.Resolvers); err == nil && len(rs) > 0 {
		opts = append(opts, "\ttls_resolvers "+strings.Join(rs, " "))
	}
	if hostsUseOnDemand(httpHosts, tc) {
		if g.askURL != "" {
			// Caddy asks CMDdy before each on-demand certificate; CMDdy approves names of
			// hosts that use on-demand TLS and applies the global rate limit.
			opts = append(opts, "\ton_demand_tls {\n\t\task "+g.askURL+"\n\t}")
		} else {
			opts = append(opts, "\t# WARNING: on-demand TLS is enabled but CMDdy's ask endpoint is not running; hosts get certificates at startup instead")
		}
	}
	leProfile := ""
	if publicACME && (tc.CertAuthority == "production" || tc.CertAuthority == "staging" || tc.CertAuthority == "") {
		switch tc.ACMEProfile {
		case "tlsserver", "shortlived":
			leProfile = tc.ACMEProfile
		}
	}
	if leProfile != "" {
		// A Let's Encrypt certificate profile needs an explicit issuer (acme_dns still applies).
		ca := ""
		if tc.CertAuthority == "staging" {
			ca = " " + acmeURLs["staging"]
		}
		opts = append(opts, fmt.Sprintf("\t# Let's Encrypt profile %q (classic = 90 days, shortlived = about 6 days)\n\tcert_issuer acme%s {\n\t\tprofile %s\n\t}", leProfile, ca, leProfile))
	} else if acmeURL, ok := acmeURLs[tc.CertAuthority]; ok && publicACME && tc.CertAuthority != "production" {
		opts = append(opts, fmt.Sprintf("\tacme_ca %s", acmeURL))
	}
	f := g.feat()
	if publicACME && tc.DNSProvider != "" {
		if !f.hasDNS(tc.DNSProvider) {
			g.noteMissing("dns:"+strings.ToLower(strings.TrimSpace(tc.DNSProvider)), "TLS & DNS-01 > DNS-01 provider")
			opts = append(opts, "\t# WARNING: DNS-01 provider "+sanitizeComment(tc.DNSProvider)+" is not in this Caddy build; certificates use the HTTP/TLS challenges instead")
		} else if dnsBlock := formatACMEDNS(tc.DNSProvider, tc.DNSCredentials); dnsBlock != "" {
			opts = append(opts, dnsBlock)
		}
	}

	if cs := writeCrowdSecGlobal(gs, f.AppSec, g.withRouteAccess(httpHosts), l4Hosts, g.catchAllHosts(gs)); cs != "" {
		if f.CrowdSec || f.CrowdSecL4 || f.AppSec {
			opts = append(opts, cs)
		} else {
			g.noteMissing("crowdsec", "")
			opts = append(opts, "\t# WARNING: CrowdSec is enabled on some hosts but this Caddy build lacks the CrowdSec bouncer; skipped")
		}
	}

	if sec := g.writeSecurityGlobal(g.db.GetSecurityConfig()); sec != "" {
		opts = append(opts, sec)
	}

	if len(l4Hosts) > 0 && !f.L4 {
		for i := range l4Hosts {
			g.noteMissing("l4", hostLabel(&l4Hosts[i]))
		}
		opts = append(opts, fmt.Sprintf("\t# WARNING: %d layer 4 host(s) skipped: this Caddy build lacks caddy-l4", len(l4Hosts)))
	} else if l4Buf.Len() > 0 {
		opts = append(opts, "\tlayer4 {\n"+l4Buf.String()+"\t}")
	}

	buf.WriteString("{\n")
	for _, opt := range opts {
		buf.WriteString(opt)
		buf.WriteString("\n")
	}
	buf.WriteString("}\n\n")
}

func formatACMEDNS(provider, credsJSON string) string {
	provider = strings.TrimSpace(strings.ToLower(provider))
	if provider == "" || strings.ContainsAny(provider, " \t\r\n{}\"`#") {
		return ""
	}
	creds := make(map[string]string)
	if strings.TrimSpace(credsJSON) != "" {
		_ = json.Unmarshal([]byte(credsJSON), &creds)
	}

	switch provider {
	case "cloudflare", "digitalocean", "duckdns":
		if token := creds["api_token"]; token != "" {
			return fmt.Sprintf("\tacme_dns %s %s", provider, quoteIfNeeded(token))
		}
	}

	keys := make([]string, 0, len(creds))
	for k, v := range creds {
		if v != "" && k != "" && !strings.ContainsAny(k, " \t\r\n{}\"`#") && models.DNSFieldAllowed(provider, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		var lines []string
		for _, k := range keys {
			lines = append(lines, fmt.Sprintf("\t\t%s %s", k, quoteIfNeeded(creds[k])))
		}
		return fmt.Sprintf("\tacme_dns %s {\n%s\n\t}", provider, strings.Join(lines, "\n"))
	}
	return fmt.Sprintf("\tacme_dns %s", provider)
}

// ========== Basic auth snippets ==========

func usesBasicAuth(h *models.Host) bool {
	return h.Type != "l4" && (h.ForwardAuthID == nil || *h.ForwardAuthID <= 0) &&
		h.BasicAuthGroupID != nil && *h.BasicAuthGroupID > 0
}

// BasicAuthSnippetName returns the Caddyfile snippet name used for a group.
func BasicAuthSnippetName(grp *models.BasicAuthGroup) string {
	slug := strings.Trim(nonSlugRe.ReplaceAllString(strings.ToLower(grp.Name), "_"), "_")
	if slug == "" {
		slug = "group"
	}
	return fmt.Sprintf("basicauth_%s_%d", slug, grp.ID)
}

// BasicAuthFilePath resolves a group's .basicauth file within the data directory.
func (g *Generator) BasicAuthFilePath(fileName string) string {
	clean := filepath.Base(strings.TrimSpace(fileName))
	if clean == "" || clean == "." || clean == string(filepath.Separator) || strings.Contains(clean, "..") {
		return ""
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".basicauth") {
		clean += ".basicauth"
	}
	return filepath.Join(g.dataDir, clean)
}

// basicAuthHasAccounts reports whether a group will produce at least one credential.
func (g *Generator) basicAuthHasAccounts(grp *models.BasicAuthGroup) bool {
	if grp.SourceType == "file" {
		p := g.BasicAuthFilePath(grp.FileName)
		if p == "" {
			return false
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return false
		}
		for _, l := range strings.Split(string(data), "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !strings.HasPrefix(l, "#") && len(strings.Fields(l)) >= 2 {
				return true
			}
		}
		return false
	}
	for _, u := range grp.Users {
		if u.Username != "" && u.PasswordHash != "" {
			return true
		}
	}
	return false
}

var bcryptRe = regexp.MustCompile(`^\$2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)

// IsBcryptHash reports whether v is a bcrypt hash (the only password form written to the Caddyfile).
func IsBcryptHash(v string) bool { return bcryptRe.MatchString(v) }

func safeAuthUser(u string) bool {
	return !strings.ContainsAny(u, " \t\r\n{}\"`#") && u != ""
}

// writeBasicAuthSnippet writes a reusable snippet holding the group's credentials
// (one "username bcrypt-hash" per line), imported inside a host's basic_auth block.
func (g *Generator) writeBasicAuthSnippet(buf *strings.Builder, grp *models.BasicAuthGroup) {
	buf.WriteString(fmt.Sprintf("# Basic auth group: %s\n", sanitizeComment(grp.Name)))
	buf.WriteString(fmt.Sprintf("(%s) {\n", BasicAuthSnippetName(grp)))
	if grp.SourceType == "file" {
		if p := g.BasicAuthFilePath(grp.FileName); p != "" {
			buf.WriteString(fmt.Sprintf("\timport %s\n", quoteIfNeeded(filepath.ToSlash(p))))
		}
	} else {
		for _, u := range grp.Users {
			if u.Username != "" && IsBcryptHash(u.PasswordHash) && safeAuthUser(u.Username) {
				buf.WriteString(fmt.Sprintf("\t%s %s\n", quoteIfNeeded(u.Username), u.PasswordHash))
			}
		}
	}
	buf.WriteString("}\n\n")
}

// ========== Host comment ==========

func sanitizeComment(s string) string {
	return strings.NewReplacer("\r", "", "\n", " ").Replace(s)
}

func (g *Generator) writeHostComment(buf *strings.Builder, host *models.Host, indent string) {
	bar := indent + "# " + strings.Repeat("=", 60) + "\n"
	buf.WriteString(bar)
	buf.WriteString(fmt.Sprintf("%s# Host: %s (id %d, type %s)\n", indent, sanitizeComment(host.Name), host.ID, host.Type))
	if host.Color != "" {
		buf.WriteString(fmt.Sprintf("%s# Color: %s\n", indent, sanitizeComment(host.Color)))
	}
	if host.SecurityTag != "" {
		buf.WriteString(fmt.Sprintf("%s# Security tags: %s\n", indent, sanitizeComment(strings.Join(models.SplitTags(host.SecurityTag), ", "))))
	}
	if strings.TrimSpace(host.Notes) != "" {
		buf.WriteString(indent + "# Notes:\n")
		for _, line := range strings.Split(strings.TrimRight(host.Notes, "\r\n"), "\n") {
			buf.WriteString(indent + "#   " + strings.TrimRight(line, "\r") + "\n")
		}
	}
	buf.WriteString(bar)
}

// ========== HTTP host rendering ==========

// SiteNames returns a host's hostnames without scheme (bare ":port" addresses left out).
func SiteNames(host *models.Host) []string { return siteNames(host) }

func siteNames(host *models.Host) []string {
	var names []string
	for _, h := range parseCSV(host.Hostnames) {
		h = strings.TrimPrefix(strings.TrimPrefix(h, "http://"), "https://")
		h = strings.TrimRight(h, "/")
		if h != "" && !strings.HasPrefix(h, ":") {
			names = append(names, h)
		}
	}
	return names
}

// siteAddresses computes the site block addresses for an HTTP host.
func (g *Generator) siteAddresses(host *models.Host, forceHTTPS bool) []string {
	names := siteNames(host)
	bare := len(names) == 0
	tlsOff := host.TLSMode == "off"
	custom := customPorts(host)

	var addrs []string
	add := func(a string) {
		for _, x := range addrs {
			if x == a {
				return
			}
		}
		addrs = append(addrs, a)
	}

	if bare {
		hp, sp := g.mainPorts(nil)
		if host.Port80 || (!host.Port443 && len(custom) == 0) {
			add(":" + hp)
		}
		if host.Port443 && !tlsOff {
			add(":" + sp)
		}
		for _, p := range custom {
			add(":" + p.Port)
		}
		return addrs
	}

	for _, n := range names {
		if tlsOff {
			if host.Port80 || (!host.Port443 && len(custom) == 0) {
				add("http://" + n)
			}
			for _, p := range custom {
				add(fmt.Sprintf("http://%s:%s", n, p.Port))
			}
			continue
		}
		if host.Port443 || (!host.Port80 && len(custom) == 0) {
			add("https://" + n)
		}
		if host.Port80 && !forceHTTPS {
			add("http://" + n)
		}
		for _, p := range custom {
			add(fmt.Sprintf("%s://%s:%s", p.Scheme, n, p.Port))
		}
	}
	return addrs
}

func (g *Generator) hasHTTPSAddress(addrs []string) bool {
	_, sp := g.mainPorts(nil)
	for _, a := range addrs {
		if strings.HasPrefix(a, "https://") || a == ":"+sp {
			return true
		}
	}
	return false
}

// renderHostBase generates the deterministic base Caddyfile block for a single HTTP/HTTPS host.
// renderHostBase renders a host's site block (without custom code blocks).
func (g *Generator) renderHostBase(host *models.Host, gs *models.GlobalSettings) (string, error) {
	out, _, err := g.renderHostBaseSrc(host, gs)
	return out, err
}

// hostLabel is how a host is named in "where does this line come from".
func hostLabel(host *models.Host) string {
	n := strings.TrimSpace(host.Name)
	if n == "" {
		n = strings.TrimSpace(strings.SplitN(host.Hostnames, "\n", 2)[0])
	}
	return "Hosts > " + n
}

// renderHostBaseSrc renders the site block and, for each line, the setting it comes from.
func (g *Generator) renderHostBaseSrc(host *models.Host, gs *models.GlobalSettings) (string, []string, error) {
	hl := hostLabel(host)
	marked, err := g.renderHostBaseMarked(host, gs, hl)
	if err != nil {
		return "", nil, err
	}
	marked = useErrorPages(marked, g.activeErrorPages())
	out, srcs := stripSrc(marked, hl)
	return out, srcs, nil
}

func (g *Generator) renderHostBaseMarked(host *models.Host, gs *models.GlobalSettings, hl string) (string, error) {
	var buf strings.Builder
	pushSrc(&buf, hl+" > Notes & Tags (name, colour, tags and notes, written as a comment)")
	g.writeHostComment(&buf, host, "")
	popSrc(&buf)

	force := g.forceHTTPS(host, gs)
	if force || (host.Type != "l4" && host.TLSMode != "off" && !host.Port80) {
		pushSrc(&buf, hl+" > Certificates & TLS tab > Force HTTPS (redirect from port 80); checks that close the connection")
		g.writeHTTPSRedirect(&buf, host, force)
		popSrc(&buf)
	}

	addrs := g.siteAddresses(host, force)
	https := g.hasHTTPSAddress(addrs)
	pushSrc(&buf, hl+" > General tab > Hostnames and ports")
	buf.WriteString(strings.Join(addrs, ", "))
	buf.WriteString(" {\n")
	popSrc(&buf)
	in := "\t"

	// Structured access logging feeds per-site stats.
	pushSrc(&buf, "CMDdy (access log for statistics and request history; "+hl+" > Monitoring tab > Request history)")
	buf.WriteString(in + "log\n")
	if host.RequestLog.Mode != "off" {
		// Which upstream answered and how long it took, for the request history.
		buf.WriteString(in + "log_append cmddy_up {http.reverse_proxy.upstream.hostport}\n")
		buf.WriteString(in + "log_append cmddy_upms {http.reverse_proxy.upstream.duration_ms}\n")
	}
	popSrc(&buf)

	if https {
		pushSrc(&buf, hl+" > Certificates & TLS tab > Certificate source and TLS versions")
		g.writeTLSDirective(&buf, host, in)
		popSrc(&buf)
		if host.HSTSEnabled {
			pushSrc(&buf, hl+" > Certificates & TLS tab > HSTS")
			// Host-only HSTS: deliberately no includeSubDomains / preload.
			buf.WriteString(in + "header Strict-Transport-Security \"max-age=31536000\"\n")
			popSrc(&buf)
		}
	}

	routes, err := g.db.ListEnabledRoutesByHost(host.ID)
	if err != nil {
		return "", fmt.Errorf("list routes for host %d: %w", host.ID, err)
	}

	for i := range routes {
		if routes[i].Overrides() || routes[i].OwnWAF() {
			return g.renderHostScoped(&buf, host, routes, hl, in)
		}
	}
	ri := in + "\t"
	preStr, err := g.accessPre(host, host, nil, hl, hl+" > Access Control tab", ri)
	if err != nil {
		return "", err
	}
	var pre strings.Builder
	pre.WriteString(preStr)

	if pre.Len() == 0 && len(routes) == 0 {
		pushSrc(&buf, hl+" > General tab > Target")
		g.writeHostRootDirectives(&buf, host, in)
		popSrc(&buf)
		g.writeErrorHandling(&buf, host, routes, hl, in)
		buf.WriteString("}\n")
		return buf.String(), nil
	}

	// Wrap everything in `route { }` so Caddy evaluates rules exactly in the listed order
	// instead of re-sorting directives (access rules first, then routes top-to-bottom).
	pushSrc(&buf, "CMDdy (keeps this host's rules in the listed order)")
	buf.WriteString(in + "route {\n")
	popSrc(&buf)
	g.writeRouteLogTags(&buf, routes, ri)
	buf.WriteString(pre.String())
	for i := range routes {
		pushSrc(&buf, routeLabel(hl, i, &routes[i]))
		if err := g.writeRouteBlock(&buf, host, &routes[i], ri, ""); err != nil {
			return "", err
		}
		popSrc(&buf)
	}
	if hasHostRootHandler(host) {
		pushSrc(&buf, hl+" > General tab > Target")
		buf.WriteString(ri + "handle {\n")
		g.writeHostRootDirectives(&buf, host, ri+"\t")
		buf.WriteString(ri + "}\n")
		popSrc(&buf)
	}
	buf.WriteString(in + "}\n")
	g.writeErrorHandling(&buf, host, routes, hl, in)
	buf.WriteString("}\n")
	return buf.String(), nil
}

// accessPre renders the blocking checks (from acc: the host itself, or the host with a
// route's own access control, plus the web application firewall of route, or of the
// host when route is nil or inherits it) in CheckOrder, then the maintenance and down
// pages (always the host's) and authentication, in the order they are evaluated.
func (g *Generator) accessPre(host, acc *models.Host, route *models.Route, hl, ac, ri string) (string, error) {
	var pre strings.Builder // access control + auth, evaluated in order before any handler
	section := func(src string, fn func()) {
		n := pre.Len()
		pushSrc(&pre, src)
		mark := pre.Len()
		fn()
		if pre.Len() == mark { // wrote nothing: drop the marker
			s := pre.String()[:n]
			pre.Reset()
			pre.WriteString(s)
			return
		}
		popSrc(&pre)
	}
	// The firewall of the route when it has its own, otherwise the host's.
	var wr *models.Route
	where := hostLabel(host)
	if route != nil && route.OwnWAF() {
		wr, where = route, where+" > route "+route.PathMatcher
	}
	// The host's client certificate comes first: it is checked in the TLS handshake.
	section(hl+" > Certificates & TLS tab > Client certificate (Certificates > Client CA)", func() { g.writeClientCert(&pre, host, ri) })
	for _, c := range g.CheckOrder(acc) {
		switch c {
		case CheckFail2Ban:
			section(ac+" > fail2ban (Threat Blocking tab)", func() { g.writeFail2Ban(&pre, acc, ri) })
		case CheckCrowdSec:
			section(ac+" > CrowdSec (Threat Blocking tab)", func() { g.writeCrowdSec(&pre, acc, ri) })
		case CheckGeoIP:
			section(ac+" > GeoIP country filter (Threat Blocking tab)", func() { g.writeGeoIP(&pre, acc, ri) })
		case CheckLAN:
			section(ac+" > LAN only", func() { g.writeLANOnly(&pre, acc, ri) })
		case CheckIP:
			section(ac+" > Client IP rules", func() { g.writeIPMatch(&pre, acc, ri) })
		case CheckACL:
			name := fmt.Sprintf("#%d", *acc.AccessListID)
			if al, err := g.db.GetAccessList(*acc.AccessListID); err == nil {
				name = al.Name
			}
			section(ac+" > IP access list, from Access Control > IP access lists > "+name, func() { g.writeAccessList(&pre, acc, ri) })
		case CheckAppSec:
			section(hl+" > CrowdSec AppSec (Threat Blocking tab)", func() { g.writeAppSec(&pre, host, ri) })
		case CheckWAF:
			section(ac+" > Web application firewall (Threat Blocking tab)", func() { pre.WriteString(g.wafText(g.effectiveWAF(host, wr), host.ID, where, ri)) })
		case CheckRateLimit:
			section(ac+" > Rate limits (global zones: Access Control > Rate limits)", func() { g.writeRateLimit(&pre, acc, ri) })
		}
	}
	// The down page comes before authentication so a visitor always sees it, even when the
	// auth server is the part that is unreachable.
	section(hl+" > Monitoring tab > Maintenance mode", func() { g.writeMaintenancePage(&pre, host, ri) })
	section(hl+" > Monitoring tab > Backend down page (defaults in Monitoring & Alerts > Health checks)", func() { g.writeDownPage(&pre, host, ri) })
	var authErr error
	if acc.ForwardAuthID != nil && *acc.ForwardAuthID > 0 {
		name := fmt.Sprintf("#%d", *acc.ForwardAuthID)
		if p, err := g.db.GetForwardAuth(*acc.ForwardAuthID); err == nil {
			name = p.Name
		}
		section(ac+" > Authentication, from Access Control > Forward auth > "+name, func() {
			authErr = g.writeForwardAuth(&pre, *acc.ForwardAuthID, acc.AuthBypassPaths, fmt.Sprintf("host_%d", acc.ID), ri)
		})
		if authErr != nil {
			return "", authErr
		}
	} else if acc.SecurityPolicyID != nil && *acc.SecurityPolicyID > 0 {
		name := fmt.Sprintf("#%d", *acc.SecurityPolicyID)
		if pol := g.db.GetSecurityConfig().Policy(*acc.SecurityPolicyID); pol != nil {
			name = pol.Name
		}
		section(ac+" > Authentication, from Access Control > caddy-security > policy "+name, func() { g.writeSecurityAuth(&pre, acc, ri) })
	} else if usesBasicAuth(acc) {
		name := fmt.Sprintf("#%d", *acc.BasicAuthGroupID)
		if grp, err := g.db.GetBasicAuthGroup(*acc.BasicAuthGroupID); err == nil {
			name = grp.Name
		}
		section(ac+" > Authentication, from Access Control > Basic auth > "+name, func() { g.writeBasicAuth(&pre, acc, ri) })
	}

	return pre.String(), nil
}

// writeDownPage serves the "backend down" page while CMDdy's health monitor
// keeps data/health/host-<id>.down.html in place. No reload is needed to switch it.
func (g *Generator) writeDownPage(buf *strings.Builder, host *models.Host, indent string) {
	if !health.PageEnabledFor(host, g.db.GetHealthSettings()) {
		return
	}
	dir := health.PageDir(g.dataDir)
	_ = os.MkdirAll(dir, 0o755)
	buf.WriteString(indent + importPageSwitch(snipDownPage, "@cmddy_backend_down", dir, health.PageFile(host.ID), nil) + "\n")
}

// writeMaintenancePage serves the maintenance page while CMDdy keeps
// data/maintenance/host-<id>.html in place. Every web host has it, so switching
// maintenance on or off never needs a reload. Bypass addresses still reach the site.
func (g *Generator) writeMaintenancePage(buf *strings.Builder, host *models.Host, indent string) {
	dir := models.MaintenanceDir(g.dataDir)
	_ = os.MkdirAll(dir, 0o755)
	var bypass []string
	for _, v := range models.SplitList(host.Maintenance.Bypass) {
		if isIPOrCIDR(v) || v == "private_ranges" {
			bypass = append(bypass, v)
		}
	}
	name := snipMaintPage
	if len(bypass) > 0 {
		name = snipMaintPageBypass
	}
	buf.WriteString(indent + importPageSwitch(name, "@cmddy_maintenance", dir, models.MaintenanceFile(host.ID), bypass) + "\n")
}

func hasHostRootHandler(host *models.Host) bool {
	switch host.Type {
	case "reverse_proxy":
		return host.DestHost != ""
	case "static":
		return host.RootDir != "" || host.BrowseEnabled
	case models.TypeRedirect:
		return strings.TrimSpace(host.RedirectTo) != ""
	case "custom":
		return strings.TrimSpace(host.CustomConfig) != ""
	case models.HostTypeStatus, models.HostTypePortal:
		return true
	}
	return false
}

// writeRedirect answers with a redirect to target (placeholders such as {uri} allowed).
func writeRedirect(buf *strings.Builder, target string, code int, indent string) {
	target = strings.TrimSpace(target)
	if target == "" {
		return
	}
	if !slices.Contains(models.RedirectCodes, code) {
		code = 302
	}
	fmt.Fprintf(buf, "%sredir %s %d\n", indent, quoteIfNeeded(target), code)
}

func (g *Generator) writeHostRootDirectives(buf *strings.Builder, host *models.Host, indent string) {
	switch host.Type {
	case "reverse_proxy":
		g.writeReverseProxyFull(buf, host.DestScheme, host.DestHost, host.DestPort,
			host.WebSocket, host.ProxyHeaders, host.StripPrefix, host.PrependPrefix, indent, &host.LoadBalance, g.hostHealthLines(host))
	case "static":
		g.writeStaticSite(buf, host.RootDir, host.BrowseEnabled, indent)
	case models.TypeRedirect:
		writeRedirect(buf, host.RedirectTo, host.RedirectCode, indent)
	case "custom":
		if host.CustomConfig != "" {
			writeIndentedBlock(buf, host.CustomConfig, indent)
		}
	case models.HostTypeStatus:
		g.writeStatusFiles(buf, indent)
	case models.HostTypePortal:
		g.writePortalHost(buf, host, indent)
	}
}

// writeHTTPSRedirect writes the HTTP site that redirects a host to HTTPS: with Force
// HTTPS, or in place of Caddy's automatic redirect when the host has checks that close
// the connection. Those checks run before the redirect so a dropped client gets nothing
// on HTTP either; 401/403/429 answers are left to the HTTPS site.
func (g *Generator) writeHTTPSRedirect(buf *strings.Builder, host *models.Host, force bool) {
	aborts := g.abortChecks(host, "\t\t")
	if !force && aborts == "" {
		return // Caddy's automatic redirect
	}
	names := siteNames(host)
	if len(names) == 0 {
		return
	}
	var custom []string
	for _, p := range customPorts(host) {
		if p.Scheme == "https" {
			custom = append(custom, p.Port)
		}
	}
	usesStandard := host.Port443 || (!host.Port80 && len(custom) == 0)
	if !usesStandard && !host.Port80 {
		// Only non-standard ports: handled by the http_redirect listener wrapper on that port.
		return
	}
	target := "https://{host}{uri}"
	if _, sp := g.mainPorts(nil); sp != "443" {
		target = fmt.Sprintf("https://{host}:%s{uri}", sp)
	}
	if !usesStandard && len(custom) > 0 {
		target = fmt.Sprintf("https://{host}:%s{uri}", custom[0])
	}
	var httpAddrs []string
	for _, n := range names {
		httpAddrs = append(httpAddrs, "http://"+n)
	}
	if force {
		buf.WriteString("# Force HTTPS: redirect HTTP to HTTPS\n")
	} else {
		buf.WriteString("# Redirect HTTP to HTTPS (Caddy's automatic redirect, after the checks that close the connection)\n")
	}
	buf.WriteString(strings.Join(httpAddrs, ", ") + " {\n")
	if aborts == "" {
		buf.WriteString(fmt.Sprintf("\tredir %s permanent\n", target))
		buf.WriteString("}\n")
		return
	}
	buf.WriteString("\t# Checks that close the connection run before the redirect\n")
	buf.WriteString("\troute {\n" + aborts)
	buf.WriteString(fmt.Sprintf("\t\tredir %s permanent\n", target))
	buf.WriteString("\t}\n")
	if gs, _ := g.threatSettings(); host.CrowdSecEnabled && g.feat().CrowdSec && crowdSecConfigured(gs) && crowdSecAbort(gs) {
		buf.WriteString("\thandle_errors {\n")
		writeCrowdSecAbort(buf, "\t\t")
		buf.WriteString("\t}\n")
	}
	buf.WriteString("}\n")
}

// abortChecks renders acc's checks that close the connection, in CheckOrder.
func (g *Generator) abortChecks(acc *models.Host, in string) string {
	var b strings.Builder
	for _, c := range g.AbortChecks(acc) {
		switch c {
		case CheckFail2Ban:
			g.writeFail2Ban(&b, acc, in)
		case CheckCrowdSec:
			g.writeCrowdSec(&b, acc, in)
		case CheckGeoIP:
			g.writeGeoIP(&b, acc, in)
		case CheckACL:
			g.writeAccessList(&b, acc, in)
		}
	}
	return b.String()
}

// writeRouteBlock writes a handle or handle_path block for a nested route.
// basicAuthGroupsOf lists the basic auth groups a host uses, its routes' own included.
func (g *Generator) basicAuthGroupsOf(h *models.Host) []int64 {
	var out []int64
	seen := map[int64]bool{}
	add := func(x *models.Host) {
		if usesBasicAuth(x) && !seen[*x.BasicAuthGroupID] {
			seen[*x.BasicAuthGroupID] = true
			out = append(out, *x.BasicAuthGroupID)
		}
	}
	add(h)
	for _, r := range g.db.RoutesOverriding(h.ID) {
		acc := h.WithAccess(r.EffectiveAccess(h))
		add(&acc)
	}
	return out
}

// withRouteAccess marks hosts as using CrowdSec when one of their routes does.
func (g *Generator) withRouteAccess(hosts []models.Host) []models.Host {
	out := make([]models.Host, len(hosts))
	for i := range hosts {
		out[i] = g.db.HostWithRouteAccess(hosts[i])
	}
	return out
}

// routeLabel names a route in "where does this line come from"; it also finds the
// route's lines again (the handle line carries it).
func routeLabel(hl string, i int, r *models.Route) string {
	m := strings.TrimSpace(r.PathMatcher)
	if m == "" {
		m = strings.TrimSpace(r.StripPrefix)
	}
	if m == "" {
		m = "(all paths)"
	}
	return fmt.Sprintf("%s > Routes tab > route %d (%s)", hl, i+1, m)
}

var (
	scopeMatcherRe = regexp.MustCompile(`@cmddy_[A-Za-z0-9_]+`)
	scopeZoneRe    = regexp.MustCompile(`\bzone cmddy_h(\d+)_`)
)

// scoped gives the named matchers in a copy of the access rules a suffix: Caddy wants
// every matcher name once per site, and the rules are repeated in each handle block.
// With ownZones the route's rate limit zones get their own names too (otherwise the
// host's zones are shared by every block that inherits them).
func scoped(text, scope string, ownZones bool) string {
	text = scopeMatcherRe.ReplaceAllStringFunc(text, func(m string) string { return m + "_" + scope })
	if ownZones {
		text = scopeZoneRe.ReplaceAllString(text, "zone cmddy_h${1}"+scope+"_")
	}
	return text
}

// orderedPre wraps access rules in a route block so Caddy keeps them in the written
// order inside a handle block (which would otherwise sort them by directive).
func orderedPre(pre, indent string) string {
	if pre == "" {
		return ""
	}
	return indent + "route {\n" + pre + indent + "}\n"
}

// renderHostScoped writes a host where at least one route has its own access control.
// Each route (and the host's own target) becomes a handle block that starts with the
// access rules that apply to it: the route's own, or a copy of the host's. handle
// blocks are mutually exclusive, so a request gets exactly the rules of the block
// that serves it.
func (g *Generator) renderHostScoped(buf *strings.Builder, host *models.Host, routes []models.Route, hl, in string) (string, error) {
	ri := in + "\t"
	bi := ri + "\t"
	pi := bi + "\t" // inside the ordered route block of each handle
	inherited := hl + " > Access Control tab (inherited)"
	hostPre, err := g.accessPre(host, host, nil, hl, inherited, pi)
	if err != nil {
		return "", err
	}
	// The host's rules are copied into several handle blocks: share them as a snippet.
	uses := 1
	for i := range routes {
		if !routes[i].Overrides() && !routes[i].OwnWAF() {
			uses++
		}
	}
	snip := hostPre != "" && uses > 1 && g.hostRulesDef(host) != ""
	hostRules := func(scope string) string {
		if !snip {
			return scoped(hostPre, scope, false)
		}
		var b strings.Builder
		pushSrc(&b, inherited+" (shared snippet "+hostRulesSnippet(host.ID)+", defined above the site)")
		b.WriteString(pi + "import " + hostRulesSnippet(host.ID) + " " + scope + "\n")
		popSrc(&b)
		return b.String()
	}
	pushSrc(buf, "CMDdy (keeps this host's rules in the listed order; some routes have their own access control)")
	buf.WriteString(in + "route {\n")
	popSrc(buf)
	for i := range routes {
		r := &routes[i]
		scope := fmt.Sprintf("r%d", r.ID)
		p := hostRules(scope)
		if r.Overrides() || r.OwnWAF() {
			acc, lab := host, inherited
			if r.Overrides() {
				a := host.WithAccess(r.EffectiveAccess(host))
				tab := "Access Control"
				if !r.AccessOverride {
					tab = "Threat Blocking"
				}
				acc, lab = &a, routeLabel(hl, i, r)+" > "+tab+" (this route's own)"
			}
			if p, err = g.accessPre(host, acc, r, hl, lab, pi); err != nil {
				return "", err
			}
			p = scoped(p, scope, r.OwnAccess())
		}
		pre := orderedPre(p, bi)
		pushSrc(buf, routeLabel(hl, i, r))
		if err := g.writeRouteBlock(buf, host, r, ri, pre); err != nil {
			return "", err
		}
		popSrc(buf)
	}
	// Requests no route takes get the host's rules too, then the host's target if it has one.
	pushSrc(buf, hl+" > General tab > Target")
	buf.WriteString(ri + "handle {\n")
	popSrc(buf)
	buf.WriteString(orderedPre(hostRules("root"), bi))
	if hasHostRootHandler(host) {
		pushSrc(buf, hl+" > General tab > Target")
		g.writeHostRootDirectives(buf, host, bi)
		popSrc(buf)
	}
	pushSrc(buf, hl+" > General tab > Target")
	buf.WriteString(ri + "}\n")
	buf.WriteString(in + "}\n")
	popSrc(buf)
	g.writeErrorHandling(buf, host, routes, hl, in)
	buf.WriteString("}\n")
	return buf.String(), nil
}

// routeMatcher is the matcher a route's handle block uses ("" = everything).
func routeMatcher(route *models.Route) string {
	if route.PathRegex && strings.TrimSpace(route.PathMatcher) != "" {
		return fmt.Sprintf("@cmddy_rt_%d", route.ID)
	}
	matcher := strings.TrimSpace(route.PathMatcher)
	if strip := route.StripPrefix; strip != "" && matcher == "" {
		matcher = strings.TrimRight(strip, "/") + "*"
	}
	return matcher
}

// writeRouteLogTags tags requests for routes with their own request history choice
// before the host's access rules run, so requests those rules reject (GeoIP, IP rules,
// rate limits...) follow the route's choice too. Written last route first: for a path
// several routes match, the first route's tag is the last one set, as in routing.
func (g *Generator) writeRouteLogTags(buf *strings.Builder, routes []models.Route, indent string) {
	var lines []string
	for i := range routes {
		rt := &routes[i]
		if rt.RequestLog.Mode == "" || rt.ID <= 0 || rt.Disabled || rt.Type == "l4" {
			continue
		}
		m := routeMatcher(rt)
		var out string
		switch {
		case m == "":
			out = fmt.Sprintf("%slog_append <cmddy_route %d\n", indent, rt.ID)
		case strings.HasPrefix(m, "@"):
			out = fmt.Sprintf("%slog_append %s <cmddy_route %d\n", indent, m, rt.ID)
		default:
			out = fmt.Sprintf("%s@cmddy_rl_%d path %s\n%slog_append @cmddy_rl_%d <cmddy_route %d\n", indent, rt.ID, m, indent, rt.ID, rt.ID)
		}
		lines = append([]string{out}, lines...)
	}
	if len(lines) == 0 {
		return
	}
	pushSrc(buf, "CMDdy (request history choices of this host's routes)")
	for _, l := range lines {
		buf.WriteString(l)
	}
	popSrc(buf)
}

// writeRouteBlock writes one route as a handle block. pre (access rules) goes first
// inside it; then the path is not stripped before them, so they see the full path.
func (g *Generator) writeRouteBlock(buf *strings.Builder, host *models.Host, route *models.Route, indent, pre string) error {
	handleDirective := "handle"
	matcher := routeMatcher(route)
	strip := route.StripPrefix
	if pre == "" && strip != "" && (matcher == strings.TrimRight(strip, "/")+"*" || matcher == strings.TrimRight(strip, "/")+"/*") {
		handleDirective = "handle_path"
		strip = ""
	}

	if route.PathRegex && strings.TrimSpace(route.PathMatcher) != "" {
		// A regular expression needs a named matcher (handle takes only path patterns inline).
		fmt.Fprintf(buf, "%s%s path_regexp %s\n", indent, matcher, quoteIfNeeded(strings.TrimSpace(route.PathMatcher)))
	}
	buf.WriteString(indent)
	if matcher != "" {
		buf.WriteString(fmt.Sprintf("%s %s {\n", handleDirective, matcher))
	} else {
		buf.WriteString(fmt.Sprintf("%s {\n", handleDirective))
	}
	in := indent + "\t"
	for _, l := range strings.Split(strings.TrimSpace(route.Notes), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			buf.WriteString(in + "# " + sanitizeComment(l) + "\n")
		}
	}
	if route.RequestLog.Mode != "" && route.ID > 0 {
		// The route has its own request history choice: tag its requests (early, so
		// requests its access control rejects are tagged too).
		fmt.Fprintf(buf, "%slog_append <cmddy_route %d\n", in, route.ID)
	}
	buf.WriteString(pre)
	if strip != "" && route.Type != "reverse_proxy" {
		buf.WriteString(fmt.Sprintf("%suri strip_prefix %s\n", in, strip))
	}

	if route.ForwardAuthID != nil && *route.ForwardAuthID > 0 {
		if err := g.writeForwardAuth(buf, *route.ForwardAuthID, route.AuthBypassPaths, fmt.Sprintf("route_%d", route.ID), in); err != nil {
			return err
		}
	}

	switch route.Type {
	case "reverse_proxy":
		hLines, distinct := g.routeHealthLines(route)
		dest := route.DestHost
		if distinct {
			dest = distinctHosts(dest)
		}
		g.writeReverseProxyFull(buf, route.DestScheme, dest, route.DestPort,
			route.WebSocket, route.ProxyHeaders, strip, route.PrependPrefix, in, &route.LoadBalance, hLines, strings.TrimRight(route.StripPrefix, "/"))
	case "static":
		g.writeStaticSite(buf, route.RootDir, route.BrowseEnabled, in)
	case models.TypeRedirect:
		writeRedirect(buf, route.RedirectTo, route.RedirectCode, in)
	case "custom":
		if route.CustomConfig != "" {
			writeIndentedBlock(buf, route.CustomConfig, in)
		}
	case models.RouteTypeInherit:
		// Same target as the host: the route only exists for its own access control,
		// threat blocking or monitoring.
		if hasHostRootHandler(host) {
			g.writeHostRootDirectives(buf, host, in)
		}
	}

	buf.WriteString(indent + "}\n")
	return nil
}

func (g *Generator) writeTLSDirective(buf *strings.Builder, host *models.Host, indent string) {
	tc, _ := g.db.GetTLSConfig()
	protoLine := ""
	switch models.HostTLSProtocols(host, tc) {
	case "tls1.2":
		protoLine = "protocols tls1.2 tls1.2"
	case "tls1.3":
		protoLine = "protocols tls1.3"
	case "tls1.2-tls1.3":
		protoLine = "protocols tls1.2 tls1.3"
	}

	head := ""
	switch host.TLSMode {
	case "internal", "self_signed":
		head = "tls internal"
	case "custom":
		if host.TLSCertFile != "" && host.TLSKeyFile != "" {
			head = fmt.Sprintf("tls %s %s", quoteIfNeeded(filepath.ToSlash(host.TLSCertFile)), quoteIfNeeded(filepath.ToSlash(host.TLSKeyFile)))
		}
	}
	var sub []string
	if protoLine != "" {
		sub = append(sub, protoLine)
	}
	if models.HostOnDemand(host, tc) && g.askURL != "" {
		// Obtain the certificate during the first handshake (approved by on_demand_tls ask).
		sub = append(sub, "on_demand")
	}
	if head == "" && host.TLSMode != "custom" {
		sub = append(sub, g.hostDNSLines(host, tc)...)
	}
	sub = append(sub, g.clientAuthTLSLines(host)...)
	if head == "" && len(sub) == 0 {
		return
	}
	if head == "" {
		head = "tls"
	}
	if len(sub) == 0 {
		buf.WriteString(indent + head + "\n")
		return
	}
	buf.WriteString(indent + head + " {\n")
	for _, l := range sub {
		buf.WriteString(indent + "\t" + l + "\n")
	}
	buf.WriteString(indent + "}\n")
}

// hostsUseOnDemand reports whether an enabled host gets certificates with on-demand TLS.
func hostsUseOnDemand(hosts []models.Host, tc *models.TLSConfig) bool {
	for i := range hosts {
		if hosts[i].Enabled && models.HostOnDemand(&hosts[i], tc) {
			return true
		}
	}
	return false
}

// readIPList loads IPs/CIDRs from list files (relative paths resolve within the data dir).
func (g *Generator) readIPList(values string) ([]string, []string) {
	var ips, missing []string
	for _, f := range parseList(values) {
		p := f
		if !filepath.IsAbs(p) {
			p = filepath.Join(g.dataDir, filepath.Clean(p))
		}
		data, err := os.ReadFile(p)
		if err != nil {
			missing = append(missing, f)
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			ips = append(ips, strings.Fields(strings.ReplaceAll(line, ",", " "))...)
		}
	}
	return ips, missing
}

func (g *Generator) resolveListPath(f string) string {
	if filepath.IsAbs(f) {
		return filepath.ToSlash(f)
	}
	return filepath.ToSlash(filepath.Join(g.dataDir, filepath.Clean(f)))
}

// ExternalFail2BanFile is an extra ban file (e.g. written by the fail2ban daemon): the
// host's own setting, else the global one, else "" (none).
func (g *Generator) ExternalFail2BanFile(host *models.Host, gs *models.GlobalSettings) string {
	f := strings.TrimSpace(host.Fail2BanFile)
	if f == "" && gs != nil {
		f = strings.TrimSpace(gs.Fail2BanFile)
	}
	if f == "" {
		return ""
	}
	return g.resolveListPath(f)
}

// nativePath returns p with OS separators. The fail2ban plugin compares file-change events
// (reported with OS separators) against the configured path, so it must match exactly.
func nativePath(p string) string { return filepath.FromSlash(p) }

// whitelistTokens turns IP/CIDR lists (one per line) into remote_ip arguments.
func whitelistTokens(lan bool, lists ...string) []string {
	var out []string
	seen := map[string]bool{}
	if lan {
		out = append(out, "private_ranges")
	}
	for _, v := range threat.Hostnames.Expand(lists...) { // hostnames become their addresses
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// crowdSecConfigured reports whether the global CrowdSec app has what it needs (an API key).
func crowdSecConfigured(gs *models.GlobalSettings) bool {
	return gs != nil && strings.TrimSpace(gs.CrowdSecAPIKey) != ""
}

// writeCrowdSecGlobal emits the global `crowdsec { }` app block when any enabled host uses CrowdSec.
func writeCrowdSecGlobal(gs *models.GlobalSettings, hasAppSec bool, hosts ...[]models.Host) string {
	used, appSec := false, false
	for _, list := range hosts {
		for i := range list {
			if list[i].AppSecEnabled && hasAppSec && appSecConfigured(gs) {
				used, appSec = true, true
			}
			if list[i].CrowdSecEnabled {
				used = true
			}
		}
	}
	if !used {
		return ""
	}
	if !crowdSecConfigured(gs) {
		return "\t# WARNING: CrowdSec is enabled on some hosts but no CrowdSec API key is set in Threat Blocking > CrowdSec; the bouncer is skipped"
	}
	var b strings.Builder
	b.WriteString("\tcrowdsec {\n")
	apiURL := strings.TrimSpace(gs.CrowdSecAPIURL)
	if apiURL == "" {
		apiURL = "http://127.0.0.1:8080"
	}
	b.WriteString("\t\tapi_url " + quoteIfNeeded(apiURL) + "\n")
	b.WriteString("\t\tapi_key " + quoteIfNeeded(strings.TrimSpace(gs.CrowdSecAPIKey)) + "\n")
	if t := strings.TrimSpace(gs.CrowdSecTickerInterval); t != "" {
		b.WriteString("\t\tticker_interval " + quoteIfNeeded(t) + "\n")
	}
	if appSec {
		b.WriteString("\t\tappsec_url " + quoteIfNeeded(strings.TrimSpace(gs.AppSecURL)) + "\n")
		b.WriteString(fmt.Sprintf("\t\tappsec_max_body_bytes %d\n", appSecMaxBody))
		if gs.AppSecFailOpen {
			b.WriteString("\t\tappsec_fail_open\n")
		}
	}
	if crowdSecAbort(gs) {
		// Blocks become Caddy errors so each host's handle_errors can close the connection.
		b.WriteString("\t\tenable_caddy_error\n")
	}
	b.WriteString("\t}")
	return b.String()
}

// appSecMaxBody is how much of a request body AppSec inspects; the rest passes unchecked.
// Without a limit the plugin holds whole uploads in memory.
const appSecMaxBody = 10 << 20

// appSecConfigured reports whether AppSec has what it needs: its URL and the bouncer key.
func appSecConfigured(gs *models.GlobalSettings) bool {
	return crowdSecConfigured(gs) && strings.TrimSpace(gs.AppSecURL) != ""
}

// crowdSecAborts reports whether the bouncer or AppSec closes connections on host.
func (g *Generator) crowdSecAborts(host *models.Host, gs *models.GlobalSettings) bool {
	f := g.feat()
	return crowdSecConfigured(gs) && crowdSecAbort(gs) &&
		((host.CrowdSecEnabled && f.CrowdSec) || (host.AppSecEnabled && f.AppSec && appSecConfigured(gs)))
}

// crowdSecAbort reports whether CrowdSec blocks close the connection instead of answering 403.
func crowdSecAbort(gs *models.GlobalSettings) bool {
	return gs != nil && models.BlockResponse(gs.Threat.CrowdSecResponse, "403") == "abort"
}

// threatSettings returns the global settings (nil when unreadable) and the threat settings.
func (g *Generator) threatSettings() (*models.GlobalSettings, models.ThreatSettings) {
	gs, _ := g.db.GetGlobalSettings()
	ts := models.DefaultThreatSettings()
	if gs != nil {
		ts = gs.Threat
	}
	return gs, ts
}

// writeFail2Ban drops (or answers 403 to) clients listed in the host's ban files.
func (g *Generator) writeFail2Ban(buf *strings.Builder, host *models.Host, indent string) {
	if !host.Fail2BanEnabled {
		return
	}
	if !g.feat().Fail2Ban {
		g.noteMissing("fail2ban", hostLabel(host))
		buf.WriteString(indent + "# WARNING: fail2ban skipped: this Caddy build lacks caddy-fail2ban\n")
		return
	}
	gs, ts := g.threatSettings()
	var files []string
	if ts.EngineEnabled {
		f := threat.BanFile(g.dataDir, host.ID)
		_ = os.MkdirAll(filepath.Dir(f), 0o755)
		files = append(files, f)
	}
	if ext := g.ExternalFail2BanFile(host, gs); ext != "" {
		files = append(files, nativePath(ext))
	}
	wl := whitelistTokens(ts.IgnoreLAN, ts.IgnoreIPs, host.Threat.IgnoreIPs)
	if len(files) == 0 {
		buf.WriteString(indent + "# WARNING: fail2ban is on but the ban engine is off and no external ban file is set\n")
	}
	for i, f := range files {
		name := "@cmddy_fail2ban"
		if i > 0 {
			name = fmt.Sprintf("@cmddy_fail2ban_%d", i+1)
		}
		if len(wl) == 0 {
			buf.WriteString(indent + "import " + snipFail2Ban + " " + name + " " + quoteIfNeeded(f) + "\n")
		} else {
			buf.WriteString(indent + "import " + snipFail2BanWL + " " + name + " " + quoteIfNeeded(f) + " " + strings.Join(wl, " ") + "\n")
		}
	}
	if ts.EngineEnabled {
		g.writeFail2BanRanges(buf, host, indent, wl, ts)
	}
}

// writeFail2BanRanges drops clients inside banned CIDR ranges. caddy-fail2ban only
// matches exact addresses, so ranges are a remote_ip matcher (the ban engine reloads
// Caddy when the active ranges change).
func (g *Generator) writeFail2BanRanges(buf *strings.Builder, host *models.Host, indent string, wl []string, ts models.ThreatSettings) {
	var ranges []string
	for _, r := range g.db.ActiveBanRanges(host.ID, host.ID == 0 || host.GlobalBans()) {
		if p, err := netip.ParsePrefix(r); err == nil {
			ranges = append(ranges, p.String())
		}
	}
	if len(ranges) == 0 {
		return
	}
	const name = "@cmddy_fail2ban_ranges"
	if len(wl) == 0 {
		buf.WriteString(indent + "import " + snipFail2BanRanges + " " + name + " " + strings.Join(ranges, " ") + "\n")
		return
	}
	// Two address lists can't both be snippet arguments: written in place.
	buf.WriteString(indent + "# fail2ban: drop clients in banned CIDR ranges (whitelisted addresses are never dropped)\n")
	buf.WriteString(indent + name + " {\n")
	buf.WriteString(indent + "\tremote_ip " + strings.Join(ranges, " ") + "\n")
	buf.WriteString(indent + "\tnot remote_ip " + strings.Join(wl, " ") + "\n")
	buf.WriteString(indent + "}\n")
	buf.WriteString(indent + "log_append " + name + " <cmddy_block fail2ban\n")
	buf.WriteString(indent + denyDirective(models.BlockResponse(ts.Fail2BanResponse, "abort"), name) + "\n")
}

// writeCrowdSec emits the CrowdSec bouncer for the host.
func (g *Generator) writeCrowdSec(buf *strings.Builder, host *models.Host, indent string) {
	if !host.CrowdSecEnabled {
		return
	}
	if !g.feat().CrowdSec {
		g.noteMissing("crowdsec", hostLabel(host))
		buf.WriteString(indent + "# WARNING: CrowdSec skipped: this Caddy build lacks the CrowdSec bouncer\n")
		return
	}
	gs, ts := g.threatSettings()
	if !crowdSecConfigured(gs) {
		buf.WriteString(indent + "# WARNING: CrowdSec enabled but no API key in Threat Blocking > CrowdSec; skipped\n")
		return
	}
	if wl := whitelistTokens(false, ts.CrowdSecIgnoreIPs, host.Threat.CrowdSecIgnoreIPs); len(wl) > 0 {
		buf.WriteString(indent + "import " + snipCrowdSecWL + " @cmddy_crowdsec " + strings.Join(wl, " ") + "\n")
	} else {
		buf.WriteString(indent + "import " + snipCrowdSec + "\n")
	}
}

// writeAppSec emits CrowdSec AppSec for the host. Routes always follow their host.
func (g *Generator) writeAppSec(buf *strings.Builder, host *models.Host, indent string) {
	if !host.AppSecEnabled {
		return
	}
	if !g.feat().AppSec {
		g.noteMissing("appsec", hostLabel(host))
		buf.WriteString(indent + "# WARNING: CrowdSec AppSec skipped: this Caddy build lacks its module\n")
		return
	}
	gs, ts := g.threatSettings()
	if !appSecConfigured(gs) {
		buf.WriteString(indent + "# WARNING: AppSec enabled but its URL or the bouncer API key is missing in Threat Blocking > CrowdSec; skipped\n")
		return
	}
	if wl := whitelistTokens(false, ts.CrowdSecIgnoreIPs, host.Threat.CrowdSecIgnoreIPs); len(wl) > 0 {
		buf.WriteString(indent + "import " + snipAppSecWL + " @cmddy_appsec " + strings.Join(wl, " ") + "\n")
	} else {
		buf.WriteString(indent + "import " + snipAppSec + "\n")
	}
}

// writeLANOnly answers 403 to clients outside private address ranges.
func (g *Generator) writeLANOnly(buf *strings.Builder, host *models.Host, indent string) {
	if !host.LANOnly {
		return
	}
	buf.WriteString(indent + "# LAN only: reject clients outside private address ranges\n")
	buf.WriteString(indent + "@cmddy_not_lan not remote_ip " + g.lanRanges() + "\n")
	buf.WriteString(indent + "log_append @cmddy_not_lan <cmddy_block lan\n")
	buf.WriteString(indent + "respond @cmddy_not_lan \"Forbidden\" 403\n")
}

// writeIPMatch emits the host's remote_ip / remote_ip_list rule (allow, or NOT = deny).
func (g *Generator) writeIPMatch(buf *strings.Builder, host *models.Host, indent string) {
	if host.IPMatchType == "" || strings.TrimSpace(host.IPMatchValues) == "" {
		return
	}
	var vals []string
	if host.IPMatchType == "remote_ip_list" {
		ips, missing := g.readIPList(host.IPMatchValues)
		for _, m := range missing {
			buf.WriteString(fmt.Sprintf("%s# WARNING: IP list file not found: %s\n", indent, sanitizeComment(m)))
		}
		vals = ips
	} else {
		vals = parseList(host.IPMatchValues)
	}
	switch {
	case len(vals) == 0 && !host.IPMatchNot:
		// Allow-list resolved to nothing: fail closed.
		buf.WriteString(indent + "# IP allow-list is empty: deny everyone\n")
		buf.WriteString(indent + "log_append <cmddy_block ip\n")
		buf.WriteString(indent + "respond \"Forbidden\" 403\n")
	case len(vals) > 0 && host.IPMatchNot:
		buf.WriteString(indent + "# Block listed client IPs (NOT)\n")
		buf.WriteString(fmt.Sprintf("%s@cmddy_ip_blocked remote_ip %s\n", indent, strings.Join(vals, " ")))
		buf.WriteString(indent + "log_append @cmddy_ip_blocked <cmddy_block ip\n")
		buf.WriteString(indent + "respond @cmddy_ip_blocked \"Forbidden\" 403\n")
	case len(vals) > 0:
		buf.WriteString(indent + "# Only allow listed client IPs\n")
		buf.WriteString(fmt.Sprintf("%s@cmddy_ip_blocked not remote_ip %s\n", indent, strings.Join(vals, " ")))
		buf.WriteString(indent + "log_append @cmddy_ip_blocked <cmddy_block ip\n")
		buf.WriteString(indent + "respond @cmddy_ip_blocked \"Forbidden\" 403\n")
	}
}

// writeGeoIP emits the host's country filter (its own or the inherited global one).
func (g *Generator) writeGeoIP(buf *strings.Builder, host *models.Host, indent string) {
	gs, ts := g.threatSettings()
	mode, countries := models.EffectiveGeoIP(host.GeoIPMode, host.GeoIPCountries, gs)
	if mode == "" {
		return
	}
	switch {
	case g.feat().GeoIP:
		g.writeGeoIPBlock(buf, mode, countries, indent)
	case mode == "whitelist":
		// An allow-list that cannot be checked must not let everyone in.
		g.noteMissing("geoip", hostLabel(host))
		buf.WriteString(indent + "# WARNING: GeoIP allow-list cannot be checked (this Caddy build lacks caddy-maxmind-geolocation): LAN only\n")
		buf.WriteString(indent + "@cmddy_geoblock not remote_ip private_ranges\n")
		buf.WriteString(indent + "log_append @cmddy_geoblock <cmddy_block geoip\n")
		buf.WriteString(indent + denyDirective(models.BlockResponse(ts.GeoIPResponse, "403"), "@cmddy_geoblock") + "\n")
	default:
		g.noteMissing("geoip", hostLabel(host))
		buf.WriteString(indent + "# WARNING: GeoIP block-list skipped: this Caddy build lacks caddy-maxmind-geolocation\n")
	}
}

// GeoIPDBPath is the database host GeoIP filters use.
func (g *Generator) GeoIPDBPath() string { return g.geoIPDBPath() }

func (g *Generator) geoIPDBPath() string {
	if gs, err := g.db.GetGlobalSettings(); err == nil && strings.TrimSpace(gs.GeoIPDBPath) != "" {
		p := strings.TrimSpace(gs.GeoIPDBPath)
		if !filepath.IsAbs(p) {
			p = filepath.Join(g.dataDir, p)
		}
		return p
	}
	// No path set: use a downloaded database if there is one.
	for _, c := range []string{
		filepath.Join(g.dataDir, "geoip", "GeoLite2-Country.mmdb"),
		filepath.Join(g.dataDir, "geoip", "dbip-country-lite.mmdb"),
		filepath.Join(g.dataDir, "geoip", "GeoLite2-City.mmdb"),
	} {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return filepath.Join(g.dataDir, "GeoLite2-Country.mmdb")
}

func (g *Generator) writeGeoIPBlock(buf *strings.Builder, mode, countries, indent string) {
	var codes []string            // countries listed as a whole
	var partial []models.GeoPlace // countries with only some provinces listed
	for _, p := range models.GeoPlaces(countries) {
		if len(p.Provinces) > 0 {
			partial = append(partial, p)
		} else {
			codes = append(codes, p.Country)
		}
	}
	if len(codes)+len(partial) == 0 {
		return
	}
	dbPath := quoteIfNeeded(filepath.ToSlash(g.geoIPDBPath()))
	key := ""
	switch mode {
	case "whitelist":
		key = "allow_countries"
	case "blacklist":
		key = "deny_countries"
	default:
		return
	}
	if len(partial) > 0 {
		g.writeProvinceBlock(buf, mode, dbPath, codes, partial, indent)
		return
	}
	// LAN / loopback clients have no country, so they are always let through here
	// (use the client IP restrictions above to block them).
	buf.WriteString(indent + "import " + snipGeoIP + " @cmddy_geoblock " + dbPath + " " + key + " " + strings.Join(codes, " ") + "\n")
}

// writeProvinceBlock writes a filter that lists provinces. Their codes repeat between
// countries (CA-ON, US-CA), so each such country is checked together with its own ones. Every
// "not" is a way in: a client is blocked when none of them lets it through.
func (g *Generator) writeProvinceBlock(buf *strings.Builder, mode, dbPath string, codes []string, partial []models.GeoPlace, indent string) {
	in := indent + "\t"
	allowed := func(lines ...string) {
		buf.WriteString(in + "not maxmind_geolocation {\n" + in + "\tdb_path " + dbPath + "\n")
		for _, l := range lines {
			buf.WriteString(in + "\t" + l + "\n")
		}
		buf.WriteString(in + "}\n")
	}
	buf.WriteString(indent + "# GeoIP country and province filter (LAN and loopback clients have no country and pass)\n")
	buf.WriteString(indent + "@cmddy_geoblock {\n")
	verb := "allow"
	if mode == "blacklist" {
		verb = "deny"
		for _, p := range partial {
			codes = append(codes, p.Country)
		}
	}
	if len(codes) > 0 {
		allowed(verb + "_countries " + strings.Join(codes, " "))
	}
	for _, p := range partial {
		allowed("allow_countries "+p.Country, verb+"_subdivisions "+strings.Join(p.Provinces, " "))
	}
	buf.WriteString(in + "not remote_ip private_ranges\n" + indent + "}\n")
	_, ts := g.threatSettings()
	buf.WriteString(indent + "log_append @cmddy_geoblock <cmddy_block geoip\n")
	buf.WriteString(indent + denyDirective(models.BlockResponse(ts.GeoIPResponse, "403"), "@cmddy_geoblock") + "\n")
}

func (g *Generator) writeBasicAuth(buf *strings.Builder, host *models.Host, indent string) {
	grp, err := g.db.GetBasicAuthGroup(*host.BasicAuthGroupID)
	if err != nil {
		return
	}
	if !g.basicAuthHasAccounts(grp) {
		buf.WriteString(fmt.Sprintf("%s# Basic auth group %q has no accounts: deny everyone\n", indent, sanitizeComment(grp.Name)))
		buf.WriteString(indent + "respond \"Unauthorized\" 401\n")
		return
	}
	matcher := ""
	if bypass := parseList(host.AuthBypassPaths); len(bypass) > 0 {
		matcher = fmt.Sprintf("@cmddy_basicauth_%d", host.ID)
		buf.WriteString(fmt.Sprintf("%s%s not path %s\n", indent, matcher, strings.Join(bypass, " ")))
		matcher += " "
	}
	buf.WriteString(indent + "log_append " + matcher + "cmddy_auth basic\n")
	buf.WriteString(fmt.Sprintf("%sbasic_auth %s{\n", indent, matcher))
	buf.WriteString(fmt.Sprintf("%s\timport %s\n", indent, BasicAuthSnippetName(grp)))
	buf.WriteString(indent + "}\n")
}

// lbLines renders a host's load balancing options (only with more than one upstream,
// except the retry options, which also help a single upstream that restarts).
func lbLines(lb *models.LoadBalance, upstreams int) []string {
	if lb == nil {
		return nil
	}
	var out []string
	if lb.Policy != "" && upstreams > 1 {
		l := "lb_policy " + lb.Policy
		if lb.PolicyArg != "" {
			l += " " + lb.PolicyArg
		}
		out = append(out, l)
	}
	if lb.Retries > 0 {
		out = append(out, fmt.Sprintf("lb_retries %d", lb.Retries))
	}
	if d := strings.TrimSpace(lb.TryDuration); d != "" {
		out = append(out, "lb_try_duration "+d)
	}
	if d := strings.TrimSpace(lb.TryInterval); d != "" {
		out = append(out, "lb_try_interval "+d)
	}
	if d := strings.TrimSpace(lb.FailDur); d != "" {
		out = append(out, "fail_duration "+d)
	}
	if lb.MaxFails > 0 {
		out = append(out, fmt.Sprintf("max_fails %d", lb.MaxFails))
	}
	return out
}

// writeReverseProxyFull writes a reverse_proxy with load balancing and Caddy health check
// options (healthLines, see health.CaddyLines).
func (g *Generator) writeReverseProxyFull(buf *strings.Builder, scheme, host, port string, websocket bool, ph models.ProxyHeaders, stripPrefix, prependPrefix, indent string, lb *models.LoadBalance, healthLines []string, fwdPrefix ...string) {
	if host == "" {
		return
	}
	if scheme == "" {
		scheme = "http"
	}
	if stripPrefix != "" {
		buf.WriteString(fmt.Sprintf("%suri strip_prefix %s\n", indent, stripPrefix))
	}
	if prependPrefix != "" {
		prefix := strings.TrimRight(prependPrefix, "/")
		if prefix != "" && !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}
		if prefix != "" {
			buf.WriteString(fmt.Sprintf("%srewrite * %s{uri}\n", indent, prefix))
		}
	}

	upstreams, tlsOn80 := upstreamAddrs(scheme, host, port)

	lines := lbLines(lb, len(upstreams))
	// A passive health check's options replace the load balancing tab's.
	for _, hl := range healthLines {
		if k, _, _ := strings.Cut(hl, " "); k == "fail_duration" || k == "max_fails" {
			kept := lines[:0]
			for _, l := range lines {
				if lk, _, _ := strings.Cut(l, " "); lk != k {
					kept = append(kept, l)
				}
			}
			lines = kept
		}
	}
	if websocket {
		// Caddy proxies WebSocket upgrades natively; disable buffering so streams flush immediately.
		lines = append(lines, "flush_interval -1")
	}
	if d := strings.TrimSpace(ph.StreamCloseDelay); d != "" {
		if _, err := time.ParseDuration(d); err == nil {
			lines = append(lines, "stream_close_delay "+d)
		}
	}
	if ph.Host {
		val := strings.TrimSpace(ph.HostValue)
		if val == "" {
			val = "{upstream_hostport}"
		}
		lines = append(lines, "header_up Host "+val)
	}
	if ph.XRealIP {
		lines = append(lines, "header_up X-Real-IP {remote_host}")
	}
	// Caddy sends X-Forwarded-For, -Proto and -Host itself (passing on the incoming values
	// only from trusted_proxies), so a ticked switch needs no line and an unticked one
	// removes the header. The removal runs after Caddy adds them, whatever trusted_proxies
	// says; trusted_proxies still decides the client IP Caddy uses for matchers and logs.
	for _, f := range []struct {
		on   bool
		name string
	}{{ph.XForwardedFor, "X-Forwarded-For"}, {ph.XForwardedProto, "X-Forwarded-Proto"}, {ph.XForwardedHost, "X-Forwarded-Host"}} {
		if !f.on {
			lines = append(lines, "header_up -"+f.name)
		}
	}
	if ph.XForwardedPort {
		lines = append(lines, "header_up X-Forwarded-Port {server_port}")
	}
	if ph.XForwardedPref {
		pref := stripPrefix
		if len(fwdPrefix) > 0 && fwdPrefix[0] != "" {
			pref = fwdPrefix[0]
		}
		if pref == "" {
			pref = prependPrefix
		}
		if pref != "" {
			lines = append(lines, "header_up X-Forwarded-Prefix "+pref)
		}
	}
	if ph.Forwarded {
		lines = append(lines, `header_up Forwarded "for={remote_host};host={host};proto={scheme}"`)
	}
	for _, l := range strings.Split(ph.Custom, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			lines = append(lines, "header_up "+t)
		}
	}
	for _, l := range strings.Split(ph.CustomDown, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			lines = append(lines, "header_down "+t)
		}
	}
	switch {
	case tlsOn80 && ph.TLSInsecureSkipVerify:
		lines = append(lines, "transport http {\n\ttls\n\ttls_insecure_skip_verify\n}")
	case tlsOn80:
		lines = append(lines, "transport http {\n\ttls\n}")
	case ph.TLSInsecureSkipVerify && scheme == "https":
		lines = append(lines, "transport http {\n\ttls_insecure_skip_verify\n}")
	}
	lines = append(lines, healthLines...)

	if len(lines) == 0 {
		buf.WriteString(fmt.Sprintf("%sreverse_proxy %s\n", indent, strings.Join(upstreams, " ")))
		return
	}
	buf.WriteString(fmt.Sprintf("%sreverse_proxy %s {\n", indent, strings.Join(upstreams, " ")))
	for _, l := range lines {
		for _, sub := range strings.Split(l, "\n") {
			buf.WriteString(indent + "\t" + sub + "\n")
		}
	}
	buf.WriteString(indent + "}\n")
}

// upstreamAddrs builds the reverse_proxy upstream addresses. Caddy rejects http:// on
// port 443 and https:// on port 80, so those are written without a scheme: plain HTTP
// is Caddy's default, and HTTPS on port 80 gets "transport http { tls }" (tlsOn80).
// The scheme is left off every address then, since Caddy wants them all alike.
func upstreamAddrs(scheme, host, port string) (addrs []string, tlsOn80 bool) {
	type up struct{ host, port, net string }
	var ups []up
	clash := false
	for _, hst := range parseCSV(host) {
		u := up{}
		if rest, ok := strings.CutPrefix(hst, "tcp/"); ok {
			// A distinct dial name (see health.DistinctDials): no scheme allowed with it.
			hst, u.net, clash = rest, "tcp/", true
		}
		u.host = hst
		if port != "" && !strings.Contains(strings.TrimPrefix(hst, "["), "]:") && strings.Count(hst, ":") == 0 {
			u.port = port
		} else if i := strings.LastIndex(hst, ":"); i > 0 && (!strings.HasPrefix(hst, "[") || strings.Contains(hst, "]:")) {
			u.host, u.port = hst[:i], hst[i+1:]
		}
		if (scheme == "http" && u.port == "443") || (scheme == "https" && u.port == "80") {
			clash = true
		}
		ups = append(ups, u)
	}
	for _, u := range ups {
		a := u.host
		if u.port == "" && u.net != "" {
			u.port = defaultUpstreamPort(scheme)
		}
		if u.port != "" {
			a += ":" + u.port
		}
		if !clash {
			a = scheme + "://" + a
		}
		addrs = append(addrs, u.net+a)
	}
	return addrs, clash && scheme == "https"
}

func defaultUpstreamPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

func (g *Generator) writeStaticSite(buf *strings.Builder, rootDir string, browse bool, indent string) {
	// Without a safe full path Caddy would serve its working folder (inside the data
	// folder, with the certificate keys) or a folder chosen relative to it.
	if err := g.CheckSiteFolder(rootDir); err != nil {
		buf.WriteString(indent + "respond \"This site's folder is not set or not allowed.\" 403\n")
		return
	}
	if rootDir != "" {
		buf.WriteString(fmt.Sprintf("%sroot * %s\n", indent, quoteIfNeeded(filepath.ToSlash(rootDir))))
	}
	if browse {
		buf.WriteString(indent + "file_server browse\n")
	} else {
		buf.WriteString(indent + "file_server\n")
	}
}

// ========== Layer 4 (caddy-l4) ==========

func l4Listens(host *models.Host, hp, sp string) []string {
	def := strings.ToLower(strings.TrimSpace(host.L4Protocol))
	type lp struct{ port, proto string }
	var ports []lp
	if host.Port80 {
		ports = append(ports, lp{hp, def})
	}
	if host.Port443 {
		ports = append(ports, lp{sp, def})
	}
	for _, p := range models.ParsePortSpecs(host.CustomPorts) {
		proto := def
		switch p.Scheme {
		case "tcp", "udp", "tcp+udp":
			proto = p.Scheme
		}
		ports = append(ports, lp{p.Port, proto})
	}
	seen := map[string]bool{}
	var out []string
	for _, x := range ports {
		p := strings.TrimPrefix(x.port, ":")
		if p == "" {
			continue
		}
		var addrs []string
		switch x.proto {
		case "udp":
			addrs = []string{"udp/:" + p}
		case "both", "tcp+udp":
			addrs = []string{":" + p, "udp/:" + p}
		default:
			addrs = []string{":" + p}
		}
		for _, a := range addrs {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// writeL4Servers groups L4 hosts by listener address so several hosts can share a port
// (e.g. SNI routing on :443); routes keep the configured host and route order.
// TCP ports in shared (used by HTTP sites) are left out and returned per port, in host
// order, to be written as listener wrappers of the HTTP server instead.
func (g *Generator) writeL4Servers(buf *strings.Builder, hosts []models.Host, indent string, shared map[string]bool) (map[string][]*models.Host, error) {
	wrapped := map[string][]*models.Host{}
	type group struct {
		listens []string
		hosts   []*models.Host
	}
	var order []string
	groups := map[string]*group{}
	for i := range hosts {
		h := &hosts[i]
		hp, sp := g.mainPorts(nil)
		all := l4Listens(h, hp, sp)
		var ls []string
		for _, a := range all {
			if k := strings.Replace(a, ":", "", 1); shared[k] {
				// ":443" -> "443", "udp/:443" -> "udp/443"
				wrapped[k] = append(wrapped[k], h)
				continue
			}
			ls = append(ls, a)
		}
		if len(ls) == 0 && len(all) > 0 {
			continue
		}
		if len(ls) == 0 {
			g.writeHostComment(buf, h, indent)
			buf.WriteString(indent + "# skipped: no listen port configured\n")
			continue
		}
		key := strings.Join(ls, " ")
		if _, ok := groups[key]; !ok {
			groups[key] = &group{listens: ls}
			order = append(order, key)
		}
		groups[key].hosts = append(groups[key].hosts, h)
	}

	for _, key := range order {
		grp := groups[key]
		buf.WriteString(indent + key + " {\n")
		in := indent + "\t"
		for _, h := range grp.hosts {
			if err := g.writeL4HostRoutes(buf, h, in); err != nil {
				return wrapped, err
			}
		}
		buf.WriteString(indent + "}\n")
	}
	return wrapped, nil
}

// l4IPConditions returns matcher lines restricting a host's L4 routes by client IP.
func (g *Generator) l4IPConditions(h *models.Host, withCrowdSec bool) []string {
	var conds []string
	positiveRemoteIP := false
	if h.IPMatchType != "" && strings.TrimSpace(h.IPMatchValues) != "" {
		var line string
		if h.IPMatchType == "remote_ip_list" {
			var files []string
			for _, f := range parseList(h.IPMatchValues) {
				files = append(files, quoteIfNeeded(g.resolveListPath(f)))
			}
			line = "remote_ip_list " + strings.Join(files, " ")
		} else {
			line = "remote_ip " + strings.Join(parseList(h.IPMatchValues), " ")
			positiveRemoteIP = !h.IPMatchNot
		}
		if h.IPMatchNot {
			line = "not " + line
		}
		conds = append(conds, line)
	}
	if h.LANOnly && !positiveRemoteIP {
		// (When an explicit remote_ip allow-list is set it already restricts clients.)
		conds = append(conds, "remote_ip "+g.lanRangesL4())
	}
	if h.CrowdSecEnabled && withCrowdSec && !g.feat().CrowdSecL4 {
		g.noteMissing("crowdsec_l4", hostLabel(h))
	}
	if h.CrowdSecEnabled && withCrowdSec && g.feat().CrowdSecL4 {
		// The layer4 crowdsec matcher matches connections CrowdSec allows.
		if gs, _ := g.db.GetGlobalSettings(); crowdSecConfigured(gs) {
			conds = append(conds, "crowdsec")
		}
	}
	return conds
}

func (g *Generator) writeL4Route(buf *strings.Builder, h *models.Host, id, matcher, sni, alpn, regexPattern string, regexCount int,
	customMatcher, destHost, destPort, proxyProto, proto, indent string) {
	if strings.TrimSpace(destHost) == "" {
		return
	}
	// CrowdSec whitelist: whitelisted clients get a route of their own without the
	// crowdsec matcher, placed before the normal route.
	if h.CrowdSecEnabled && g.feat().CrowdSecL4 {
		if gs, _ := g.db.GetGlobalSettings(); crowdSecConfigured(gs) {
			if wl := whitelistTokens(false, gs.Threat.CrowdSecIgnoreIPs, h.Threat.CrowdSecIgnoreIPs); len(wl) > 0 {
				g.writeL4RouteVariant(buf, h, id+"_wl", matcher, sni, alpn, regexPattern, regexCount, customMatcher, destHost, destPort, proxyProto, proto, indent,
					false, []string{"remote_ip " + strings.Join(wl, " ")})
			}
		}
	}
	g.writeL4RouteVariant(buf, h, id, matcher, sni, alpn, regexPattern, regexCount, customMatcher, destHost, destPort, proxyProto, proto, indent, true, nil)
}

func (g *Generator) writeL4RouteVariant(buf *strings.Builder, h *models.Host, id, matcher, sni, alpn, regexPattern string, regexCount int,
	customMatcher, destHost, destPort, proxyProto, proto, indent string, withCrowdSec bool, extra []string) {
	matcher = strings.ToLower(strings.TrimSpace(matcher))
	var lines []string // matcher set lines (AND-ed)

	switch matcher {
	case "", "any":
	case "tls", "quic":
		snis, alpns := parseCSV(sni), parseCSV(alpn)
		if len(snis) == 0 && len(alpns) == 0 {
			lines = append(lines, matcher)
		} else {
			block := matcher + " {"
			if len(snis) > 0 {
				block += "\n\tsni " + strings.Join(snis, " ")
			}
			if len(alpns) > 0 {
				block += "\n\talpn " + strings.Join(alpns, " ")
			}
			lines = append(lines, block+"\n}")
		}
	case "http":
		if hosts := parseCSV(sni); len(hosts) > 0 {
			lines = append(lines, "http {\n\thost "+strings.Join(hosts, " ")+"\n}")
		} else {
			lines = append(lines, "http")
		}
	case "regexp":
		if regexPattern != "" {
			l := "regexp " + strconvQuote(regexPattern)
			if regexCount > 0 {
				l += fmt.Sprintf(" %d", regexCount)
			}
			lines = append(lines, l)
		}
	case "custom":
		for _, l := range strings.Split(strings.TrimRight(customMatcher, "\r\n"), "\n") {
			if t := strings.TrimRight(l, " \t\r"); strings.TrimSpace(t) != "" {
				lines = append(lines, t)
			}
		}
	default:
		lines = append(lines, matcher)
	}
	lines = append(lines, g.l4IPConditions(h, withCrowdSec)...)
	lines = append(lines, extra...)

	name := ""
	if len(lines) > 0 {
		name = "@" + id
		buf.WriteString(indent + name + " {\n")
		for _, l := range lines {
			for _, sub := range strings.Split(l, "\n") {
				buf.WriteString(indent + "\t" + sub + "\n")
			}
		}
		buf.WriteString(indent + "}\n")
	}

	isUDP := strings.ToLower(strings.TrimSpace(proto)) == "udp"
	var targets []string
	for _, d := range parseCSV(destHost) {
		t := d
		if destPort != "" && !strings.Contains(d, ":") {
			t = d + ":" + destPort
		}
		if isUDP && !strings.HasPrefix(t, "udp/") {
			t = "udp/" + t
		}
		targets = append(targets, t)
	}

	if name != "" {
		buf.WriteString(fmt.Sprintf("%sroute %s {\n", indent, name))
	} else {
		buf.WriteString(indent + "route {\n")
	}
	var opts []string
	if proxyProto == "v1" || proxyProto == "v2" {
		opts = append(opts, "proxy_protocol "+proxyProto)
	}
	// Passive health check (caddy-l4): Monitoring tab > Health check > L4 Passive.
	opts = append(opts, health.L4Lines(h, g.db.GetHealthSettings())...)
	if len(opts) > 0 {
		buf.WriteString(fmt.Sprintf("%s\tproxy %s {\n", indent, strings.Join(targets, " ")))
		for _, o := range opts {
			buf.WriteString(indent + "\t\t" + o + "\n")
		}
		buf.WriteString(indent + "\t}\n")
	} else {
		buf.WriteString(fmt.Sprintf("%s\tproxy %s\n", indent, strings.Join(targets, " ")))
	}
	buf.WriteString(indent + "}\n")
}

// ========== Unknown Host Catch-All Block ==========

func (g *Generator) writeUnknownHostBlock(buf *strings.Builder, gs *models.GlobalSettings, bareUsed map[string]bool) {
	if gs == nil || gs.UnknownHostAction == "" || gs.UnknownHostAction == "none" {
		return
	}
	var addrs []string
	hp, sp := g.mainPorts(gs)
	for _, a := range []string{":" + hp, ":" + sp} {
		if !bareUsed[a] {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return
	}

	buf.WriteString("# Global fallback for requests to unknown hostnames\n")
	buf.WriteString(strings.Join(addrs, ", ") + " {\n")
	g.writeCatchAllBody(buf, gs)
	buf.WriteString("}\n")
}

// ========== Helpers ==========

func writeIndentedBlock(buf *strings.Builder, content, indent string) {
	for _, line := range strings.Split(strings.TrimRight(content, "\r\n"), "\n") {
		trimmed := strings.TrimRight(line, " \t\r")
		if trimmed == "" {
			buf.WriteString("\n")
		} else {
			buf.WriteString(indent + trimmed + "\n")
		}
	}
}

func quoteIfNeeded(s string) string {
	// Caddy splits tokens on any Unicode space (unicode.IsSpace), not only ASCII ones.
	if s == "" || strings.ContainsAny(s, "\"{}#`\\") || strings.IndexFunc(s, unicode.IsSpace) >= 0 || strings.HasPrefix(s, "<<") {
		return strconvQuote(s)
	}
	return s
}

// strconvQuote quotes a Caddyfile token. Caddy keeps backslashes literally except before a quote,
// so prefer a raw backtick token when possible.
func strconvQuote(s string) string {
	if !strings.Contains(s, "`") {
		return "`" + s + "`"
	}
	if representable(s) {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	// Neither form can hold this value; keep it one token (the handlers reject such values).
	return "`" + strings.ReplaceAll(s, "`", "'") + "`"
}

// Representable reports whether s can be written as one Caddyfile token unchanged. Caddy
// has no escape for a backslash before a quote, so a value with a backtick (which rules out
// a backtick token) plus \" or a trailing backslash (which break a "..." token) cannot.
func Representable(s string) bool { return representable(s) }

func representable(s string) bool {
	return !strings.Contains(s, "`") || !(strings.Contains(s, `\"`) || strings.HasSuffix(s, `\`))
}

func filterEnabled(hosts []models.Host) []models.Host {
	var out []models.Host
	for _, h := range hosts {
		if h.Enabled {
			out = append(out, h)
		}
	}
	return out
}

func parseCSV(s string) []string {
	if s == "" {
		return nil
	}
	return models.SplitList(s)
}

func parseList(s string) []string {
	if s == "" {
		return nil
	}
	replacer := strings.NewReplacer("\r\n", "\n", ",", "\n")
	var result []string
	for _, l := range strings.Split(replacer.Replace(s), "\n") {
		result = append(result, strings.Fields(l)...)
	}
	return result
}

// DataDir returns the generator's data directory.
// StoragePath is Caddy's certificate storage: the Global Settings override, or
// <data>/caddy/data/caddy (the same folder Caddy's XDG_DATA_HOME points at).
func (g *Generator) StoragePath(gs *models.GlobalSettings) string {
	if gs != nil && strings.TrimSpace(gs.StorageDir) != "" {
		return filepath.FromSlash(g.resolveListPath(strings.TrimSpace(gs.StorageDir)))
	}
	return filepath.Join(g.dataDir, "caddy", "data", "caddy")
}

func (g *Generator) DataDir() string {
	return g.dataDir
}

// userHeader picks the copied forward-auth header that names the signed-in user.
func userHeader(trust string) string {
	hs := parseList(trust)
	for _, pref := range []string{"remote-user", "x-authentik-username", "x-forwarded-user", "x-auth-request-user", "remote-email"} {
		for _, h := range hs {
			name := h
			if i := strings.Index(h, ">"); i > 0 {
				name = h[i+1:]
			}
			if strings.EqualFold(name, pref) {
				return name
			}
		}
	}
	for _, h := range hs {
		if strings.Contains(strings.ToLower(h), "user") && !strings.Contains(h, ">") {
			return h
		}
	}
	return ""
}

// writeStatusFiles serves data/status (the public status page, a static page CMDdy
// rewrites every 30 seconds) as the status host's content, so nothing of CMDdy itself is
// exposed.
func (g *Generator) writeStatusFiles(buf *strings.Builder, indent string) {
	dir := models.StatusDir(g.dataDir)
	_ = os.MkdirAll(dir, 0o755)
	buf.WriteString(indent + "root * " + quoteIfNeeded(nativePath(dir)) + "\n")
	buf.WriteString(indent + "header Cache-Control \"no-cache\"\n")
	buf.WriteString(indent + "header X-Robots-Tag \"noindex\"\n")
	buf.WriteString(indent + "@cmddy_status_paths not path / /index.html /status.json\n")
	buf.WriteString(indent + "respond @cmddy_status_paths 404\n")
	buf.WriteString(indent + "file_server\n")
}

// adminSocket mirrors caddy.AdminSocket (no import cycle).
func adminSocket(api string) string {
	var p string
	switch {
	case strings.HasPrefix(api, "unix/"):
		p = strings.TrimPrefix(api, "unix/") // unix//path, or unix/C:/path on Windows
	case strings.HasPrefix(api, "unix:"):
		p = strings.TrimPrefix(api, "unix:")
	default:
		return ""
	}
	return filepath.FromSlash(socketPath(p))
}

// AdminLine is the global "admin" option for the configured admin API address.
func (g *Generator) AdminLine() string {
	if sock := adminSocket(g.adminAPI); sock != "" {
		// Admin API on a Unix socket: only processes that can open it (CMDdy) reach it.
		return "\tadmin unix/" + filepath.ToSlash(sock)
	}
	if g.adminAPI != "" {
		if u, err := url.Parse(g.adminAPI); err == nil && u.Host != "" {
			return fmt.Sprintf("\tadmin %s", u.Host)
		}
	}
	return ""
}

var adminLineRe = regexp.MustCompile(`(?m)^\tadmin [^\n{]*$`)

// PatchAdminLine makes a generated Caddyfile use the given admin line (so a
// configuration applied before the admin address changed still reaches CMDdy).
func PatchAdminLine(content, line string) (string, bool) {
	if line == "" || !strings.HasPrefix(content, "#") && !strings.HasPrefix(content, "{") {
		return content, false
	}
	loc := adminLineRe.FindStringIndex(content)
	if loc == nil || content[loc[0]:loc[1]] == line {
		return content, false
	}
	return content[:loc[0]] + line + content[loc[1]:], true
}

// L4ListensForTest exposes l4Listens to other packages' tests.
func L4ListensForTest(h *models.Host, hp, sp string) []string { return l4Listens(h, hp, sp) }
