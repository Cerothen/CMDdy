package caddyfile

import (
	"fmt"
	"strings"

	"github.com/Cerothen/CMDdy/internal/errpages"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Catch-all sites answer names no host serves: the unknown hosts fallback (:80, :443)
// and the wildcard certificate sites (*.domain). They have no host settings of their
// own, so every global blocking setting applies to them.

const catchAllName = "Unknown hostnames"

// catchAllHost is the stand-in host whose checks the catch-all sites run: fail2ban with
// the global bans, CrowdSec when an API key is set, AppSec when it is on for every host, and the global GeoIP filter, web
// application firewall and rate limits (the zones applied to all hosts).
func (g *Generator) catchAllHost(gs *models.GlobalSettings) *models.Host {
	_, ts := g.threatSettings()
	f := g.feat()
	return &models.Host{
		Name:            catchAllName,
		Fail2BanEnabled: f.Fail2Ban && (ts.EngineEnabled || (gs != nil && strings.TrimSpace(gs.Fail2BanFile) != "")),
		CrowdSecEnabled: f.CrowdSec && crowdSecConfigured(gs),
		AppSecEnabled:   f.AppSec && appSecConfigured(gs) && gs.AppSecAllHosts,
	}
}

// catchAllHosts returns the stand-in host when the Caddyfile has a catch-all site.
func (g *Generator) catchAllHosts(gs *models.GlobalSettings) []models.Host {
	has := gs != nil && gs.UnknownHostAction != "" && gs.UnknownHostAction != "none"
	if !has {
		if list, err := g.db.ListWildcardCerts(); err == nil {
			for _, w := range list {
				has = has || w.Enabled
			}
		}
	}
	if !has {
		return nil
	}
	return []models.Host{*g.catchAllHost(gs)}
}

// catchAllChecks renders the global blocking checks in CheckOrder: connection drops
// first, then 403, then 429.
func (g *Generator) catchAllChecks(acc *models.Host, in string) string {
	var b strings.Builder
	for _, c := range g.CheckOrder(acc) {
		switch c {
		case CheckFail2Ban:
			g.writeFail2Ban(&b, acc, in)
		case CheckCrowdSec:
			g.writeCrowdSec(&b, acc, in)
		case CheckGeoIP:
			g.writeGeoIP(&b, acc, in)
		case CheckAppSec:
			g.writeAppSec(&b, acc, in)
		case CheckWAF:
			b.WriteString(g.wafText(g.effectiveWAF(acc, nil), 0, catchAllName, in))
		case CheckRateLimit:
			g.writeRateLimit(&b, acc, in)
		}
	}
	return b.String()
}

// writeCatchAllBody writes the body of a catch-all site: the access log the scanner
// detection counts, the global blocking checks and the unknown hosts response, in one
// route so Caddy keeps that order.
func (g *Generator) writeCatchAllBody(buf *strings.Builder, gs *models.GlobalSettings) {
	_, ts := g.threatSettings()
	if ts.LogsUnknownHosts() {
		buf.WriteString("\t# Access log so fail2ban scanner detection sees requests to unknown hostnames\n")
		buf.WriteString("\tlog\n")
	}
	acc := g.catchAllHost(gs)
	checks := g.catchAllChecks(acc, "\t\t")
	in := "\t"
	if checks != "" {
		buf.WriteString("\t# Global blocking checks (Threat Blocking; Access Control > Rate limits), then the unknown hosts response\n")
		buf.WriteString("\troute {\n" + checks)
		in = "\t\t"
	}
	g.writeUnknownHostResponse(buf, gs, in)
	if checks != "" {
		buf.WriteString("\t}\n")
	}
	if g.crowdSecAborts(acc, gs) {
		buf.WriteString("\thandle_errors {\n")
		writeCrowdSecAbort(buf, "\t\t")
		buf.WriteString("\t}\n")
	}
}

// writeUnknownHostResponse writes the Unknown Hosts response (Global Settings).
func (g *Generator) writeUnknownHostResponse(buf *strings.Builder, gs *models.GlobalSettings, in string) {
	action := ""
	if gs != nil {
		action = gs.UnknownHostAction
	}
	switch {
	case action == "redirect" && gs.UnknownHostRedirectURL != "":
		buf.WriteString(fmt.Sprintf("%sredir %s 302\n", in, quoteIfNeeded(gs.UnknownHostRedirectURL)))
	case action == "444":
		buf.WriteString(in + "# 444-style: close the connection without a response\n")
		buf.WriteString(in + "abort\n")
	case action == "html" || action == "page":
		p := g.unknownHostPage(gs)
		if file := g.diskPageFile(p, action); file != "" {
			writeDiskPage(buf, in, file, "404")
		} else {
			writeTemplatedPage(buf, in, errpages.ForCaddy(p, action), "404")
		}
	default: // "404", or a redirect without a URL
		buf.WriteString(in + "respond \"404 Not Found\" 404\n")
	}
}
