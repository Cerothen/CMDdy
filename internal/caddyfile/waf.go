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
func (g *Generator) wafText(w models.WAFSettings, hostID int64, where, indent string) string {
	if !w.On() {
		return ""
	}
	if !g.feat().WAF {
		g.noteMissing("waf", where)
		return indent + "# WARNING: web application firewall skipped: this Caddy build lacks coraza-caddy\n"
	}
	var b strings.Builder
	engine := "On"
	if w.Mode == "detect" {
		engine = "DetectionOnly"
	}
	fmt.Fprintf(&b, "%s# Web application firewall: OWASP Core Rule Set, %s, paranoia level %d, anomaly threshold %d\n", indent,
		map[string]string{"block": "blocking", "detect": "detection only (logs, never blocks)"}[w.Mode], w.Paranoia, w.AnomalyThreshold)
	var pathCtl, static, tail []string
	for _, e := range g.wafExclusions(hostID) {
		if e.Path != "" { // path-scoped: switched off per request before the rules run
			pathCtl = append(pathCtl, wafExclusionCtl(e))
		} else {
			static = append(static, wafExclusionStatic(e))
		}
	}
	if ex := strings.Fields(strings.ReplaceAll(w.ExcludeRules, ",", " ")); len(ex) > 0 {
		tail = append(tail, "SecRuleRemoveById "+strings.Join(ex, " "))
	}
	for _, l := range strings.Split(w.Directives, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			tail = append(tail, l)
		}
	}
	p, t, id := fmt.Sprint(w.Paranoia), fmt.Sprint(w.AnomalyThreshold), fmt.Sprint(hostID)
	if len(pathCtl)+len(static)+len(tail) == 0 {
		// Nothing of the host's own: the shared snippet holds the rest.
		b.WriteString(indent + "import " + snipWAF + " " + engine + " " + p + " " + t + " " + id + "\n")
		return b.String()
	}
	b.WriteString(wafRoute(indent, engine, p, t, id, pathCtl, static, tail))
	return b.String()
}

// wafRoute writes the coraza_waf handler. It is wrapped in its own route block:
// coraza_waf has no directive order, so it can only stand inside a route, and the host
// and route blocks are not always one. pathCtl goes before the Core Rule Set, static
// after the rule engine line, tail after the host marker rule.
func wafRoute(indent, engine, paranoia, threshold, hostID string, pathCtl, static, tail []string) string {
	in, in2, in3 := indent+"\t", indent+"\t\t", indent+"\t\t\t"
	var b strings.Builder
	lines := func(ls []string) {
		for _, l := range ls {
			b.WriteString(in3 + l + "\n")
		}
	}
	b.WriteString(indent + "route {\n")
	b.WriteString(in + "coraza_waf {\n")
	b.WriteString(in2 + "load_owasp_crs\n")
	b.WriteString(in2 + "directives `\n")
	b.WriteString(in3 + "Include @coraza.conf-recommended\n")
	b.WriteString(in3 + "Include @crs-setup.conf.example\n")
	fmt.Fprintf(&b, "%sSecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%s\"\n", in3, paranoia)
	fmt.Fprintf(&b, "%sSecAction \"id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%s\"\n", in3, threshold)
	lines(pathCtl)
	b.WriteString(in3 + "Include @owasp_crs/*.conf\n")
	b.WriteString(in3 + "SecRuleEngine " + engine + "\n")
	lines(static)
	// Marks every request the rules scored with this host, so CMDdy's firewall events can
	// name the host (Coraza's own log lines only carry the server address).
	fmt.Fprintf(&b, "%sSecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE \"@gt 0\" \"id:%d,phase:5,pass,log,severity:NOTICE,msg:'%s%s score %%{TX.BLOCKING_INBOUND_ANOMALY_SCORE}'\"\n",
		in3, WAFMarkerRuleID, WAFMarkerPrefix, hostID)
	lines(tail)
	b.WriteString(in2 + "`\n")
	b.WriteString(in + "}\n")
	b.WriteString(indent + "}\n")
	return b.String()
}

// WAFMarkerRuleID is the id of the rule that tags scored requests with their host, and
// WAFMarkerPrefix starts its message ("CMDdy host 12 score 10").
const (
	WAFMarkerRuleID = 9999
	WAFMarkerPrefix = "CMDdy host "
)

// wafExclusionBaseID is added to an exclusion's id to give its SecLang rule a unique id.
const wafExclusionBaseID = 10000

func (g *Generator) wafExclusions(hostID int64) []models.WAFExclusion {
	all, err := g.db.ListWAFExclusions()
	if err != nil {
		return nil
	}
	out := []models.WAFExclusion{}
	for _, e := range all {
		if (e.HostID == 0 || e.HostID == hostID) && e.Validate() == nil {
			out = append(out, e)
		}
	}
	return out
}

// wafExclusionCtl turns a rule (or one variable of it) off for paths under e.Path.
func wafExclusionCtl(e models.WAFExclusion) string {
	ctl := fmt.Sprintf("ctl:ruleRemoveById=%d", e.RuleID)
	if e.Variable != "" {
		ctl = fmt.Sprintf("ctl:ruleRemoveTargetById=%d;%s", e.RuleID, e.Variable)
	}
	return fmt.Sprintf("SecRule REQUEST_FILENAME \"@beginsWith %s\" \"id:%d,phase:1,pass,nolog,%s\"", e.Path, wafExclusionBaseID+e.ID, ctl)
}

// wafExclusionStatic turns a rule (or one variable of it) off everywhere on the host.
func wafExclusionStatic(e models.WAFExclusion) string {
	if e.Variable != "" {
		return fmt.Sprintf("SecRuleUpdateTargetById %d \"!%s\"", e.RuleID, e.Variable)
	}
	return fmt.Sprintf("SecRuleRemoveById %d", e.RuleID)
}
