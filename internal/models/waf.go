package models

import (
	"fmt"
	"regexp"
	"strings"
)

// WAFSettings configures the Coraza web application firewall with the OWASP Core Rule
// Set. Global Settings hold the defaults; a host inherits them or sets its own, and a
// route inherits its host's or sets its own.
type WAFSettings struct {
	// Mode: "" or "inherit" (use the level above), "off", "detect" (log only), "block".
	Mode string `json:"mode"`
	// Paranoia level 1-4 (higher catches more and blocks more legitimate traffic); 0 = inherit.
	Paranoia int `json:"paranoia"`
	// AnomalyThreshold is the inbound anomaly score that blocks a request (CRS default 5); 0 = inherit.
	AnomalyThreshold int `json:"anomaly_threshold"`
	// ExcludeRules lists CRS rule ids or ranges to turn off (e.g. "942100 920300-920350"); "" = inherit.
	ExcludeRules string `json:"exclude_rules"`
	// Directives are extra SecLang lines added after the rules; "" = inherit.
	Directives string `json:"directives"`
}

// DefaultWAF is used when nothing is set anywhere.
func DefaultWAF() WAFSettings {
	return WAFSettings{Mode: "off", Paranoia: 1, AnomalyThreshold: 5}
}

// Inherits reports whether the mode comes from the level above.
func (w WAFSettings) Inherits() bool { return w.Mode == "" || w.Mode == "inherit" }

// Over returns w with every unset value taken from parent.
func (w WAFSettings) Over(parent WAFSettings) WAFSettings {
	out := w
	if out.Inherits() {
		out.Mode = parent.Mode
	}
	if out.Paranoia == 0 {
		out.Paranoia = parent.Paranoia
	}
	if out.AnomalyThreshold == 0 {
		out.AnomalyThreshold = parent.AnomalyThreshold
	}
	if strings.TrimSpace(out.ExcludeRules) == "" {
		out.ExcludeRules = parent.ExcludeRules
	}
	if strings.TrimSpace(out.Directives) == "" {
		out.Directives = parent.Directives
	}
	return out
}

// On reports whether the firewall inspects requests.
func (w WAFSettings) On() bool { return w.Mode == "detect" || w.Mode == "block" }

var wafRuleRe = regexp.MustCompile(`^\d{1,7}(-\d{1,7})?$`)

// Validate checks the values (top is true for the global defaults, which can't inherit).
func (w *WAFSettings) Validate(top bool) error {
	switch w.Mode {
	case "", "inherit":
		if top {
			w.Mode = "off"
		} else {
			w.Mode = ""
		}
	case "off", "detect", "block":
	default:
		return errf("firewall mode must be inherit, off, detect or block")
	}
	if w.Paranoia < 0 || w.Paranoia > 4 {
		return errf("paranoia level must be 1 to 4")
	}
	if w.AnomalyThreshold < 0 || w.AnomalyThreshold > 1000 {
		return errf("anomaly threshold must be 1 to 1000")
	}
	if top {
		if w.Paranoia == 0 {
			w.Paranoia = 1
		}
		if w.AnomalyThreshold == 0 {
			w.AnomalyThreshold = 5
		}
	}
	for _, f := range strings.Fields(strings.ReplaceAll(w.ExcludeRules, ",", " ")) {
		if !wafRuleRe.MatchString(f) {
			return errf("rule exclusions are rule ids or ranges like 942100 or 920300-920350, not %q", f)
		}
	}
	if strings.Contains(w.Directives, "`") {
		return errf("firewall directives can't contain backticks")
	}
	if len(w.Directives) > 20000 {
		return errf("firewall directives are too long")
	}
	return nil
}

func errf(format string, a ...interface{}) error { return fmt.Errorf(format, a...) }

// OwnWAF reports whether a route sets any firewall value of its own.
func (r *Route) OwnWAF() bool {
	w := r.WAF
	return !r.Disabled && r.Type != "l4" && (!w.Inherits() || w.Paranoia != 0 || w.AnomalyThreshold != 0 ||
		strings.TrimSpace(w.ExcludeRules) != "" || strings.TrimSpace(w.Directives) != "")
}

// WAFExclusion turns one Core Rule Set rule off where it caused a false positive: on one
// host (HostID) or every host (0), for paths starting with Path or everywhere (""), and
// for one matched variable such as ARGS:q (Variable) or the whole rule ("").
type WAFExclusion struct {
	ID        int64  `json:"id"`
	HostID    int64  `json:"host_id"`
	RuleID    int    `json:"rule_id"`
	Path      string `json:"path"`
	Variable  string `json:"variable"`
	Note      string `json:"note"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
}

var (
	wafPathRe = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/\-]*$`)
	wafVarRe  = regexp.MustCompile(`^([A-Z_]+)(:[A-Za-z0-9_.\-\[\]]{1,100})?$`)
)

// wafVarCollections are the request collections an exclusion may name.
var wafVarCollections = map[string]bool{
	"ARGS": true, "ARGS_GET": true, "ARGS_POST": true, "ARGS_NAMES": true, "ARGS_GET_NAMES": true,
	"ARGS_POST_NAMES": true, "REQUEST_COOKIES": true, "REQUEST_COOKIES_NAMES": true, "REQUEST_HEADERS": true,
	"REQUEST_HEADERS_NAMES": true, "REQUEST_URI": true, "REQUEST_URI_RAW": true, "REQUEST_BASENAME": true,
	"REQUEST_FILENAME": true, "REQUEST_LINE": true, "REQUEST_BODY": true, "QUERY_STRING": true, "FILES": true,
	"FILES_NAMES": true, "XML": true,
}

// Validate checks and tidies an exclusion. Everything it lets through is safe to put
// inside a SecLang directive.
func (e *WAFExclusion) Validate() error {
	if e.RuleID < 1 || e.RuleID > 9999999 {
		return errf("rule id must be a number from 1 to 9999999")
	}
	if e.HostID < 0 {
		return errf("invalid host")
	}
	e.Path = strings.TrimSpace(e.Path)
	if e.Path != "" && (!wafPathRe.MatchString(e.Path) || len(e.Path) > 300) {
		return errf("path must start with / and contain only URL path characters (no spaces or quotes)")
	}
	e.Variable = strings.TrimSpace(e.Variable)
	if e.Variable != "" {
		m := wafVarRe.FindStringSubmatch(e.Variable)
		if m == nil || !wafVarCollections[m[1]] {
			return errf("variable must be a request collection such as ARGS, ARGS:name, REQUEST_COOKIES:name or REQUEST_HEADERS:name")
		}
	}
	e.Note = strings.TrimSpace(e.Note)
	if len(e.Note) > 300 {
		return errf("note is too long")
	}
	return nil
}
