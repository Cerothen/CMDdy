package caddyfile

import (
	"fmt"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// effectiveWAF resolves the firewall settings: route over host over Global Settings.
func (g *Generator) effectiveWAF(host *models.Host, route *models.Route) models.WAFSettings {
	w := host.WAF.Over(g.db.GetWAFSettings())
	if route != nil {
		w = route.WAF.Over(w)
	}
	return w
}

// wafText renders the coraza_waf handler (OWASP Core Rule Set) for one scope, or a
// note when the Caddy build lacks the plugin.
func (g *Generator) wafText(w models.WAFSettings, where, indent string) string {
	if !w.On() {
		return ""
	}
	if !g.feat().WAF {
		g.noteMissing("waf", where)
		return indent + "# WARNING: web application firewall skipped: this Caddy build lacks coraza-caddy\n"
	}
	// Wrapped in its own route block: coraza_waf has no directive order, so it can only
	// stand inside a route, and the host and route blocks are not always one.
	in, in2, in3 := indent+"\t", indent+"\t\t", indent+"\t\t\t"
	var b strings.Builder
	engine := "On"
	if w.Mode == "detect" {
		engine = "DetectionOnly"
	}
	fmt.Fprintf(&b, "%s# Web application firewall: OWASP Core Rule Set, %s, paranoia level %d, anomaly threshold %d\n", indent,
		map[string]string{"block": "blocking", "detect": "detection only (logs, never blocks)"}[w.Mode], w.Paranoia, w.AnomalyThreshold)
	b.WriteString(indent + "route {\n")
	b.WriteString(in + "coraza_waf {\n")
	b.WriteString(in2 + "load_owasp_crs\n")
	b.WriteString(in2 + "directives `\n")
	b.WriteString(in3 + "Include @coraza.conf-recommended\n")
	b.WriteString(in3 + "Include @crs-setup.conf.example\n")
	fmt.Fprintf(&b, "%sSecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d\"\n", in3, w.Paranoia)
	fmt.Fprintf(&b, "%sSecAction \"id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d\"\n", in3, w.AnomalyThreshold)
	b.WriteString(in3 + "Include @owasp_crs/*.conf\n")
	b.WriteString(in3 + "SecRuleEngine " + engine + "\n")
	if ex := strings.Fields(strings.ReplaceAll(w.ExcludeRules, ",", " ")); len(ex) > 0 {
		b.WriteString(in3 + "SecRuleRemoveById " + strings.Join(ex, " ") + "\n")
	}
	for _, l := range strings.Split(w.Directives, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			b.WriteString(in3 + l + "\n")
		}
	}
	b.WriteString(in2 + "`\n")
	b.WriteString(in + "}\n")
	b.WriteString(indent + "}\n")
	return b.String()
}
