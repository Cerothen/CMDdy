package handlers

import (
	"github.com/Cerothen/CMDdy/internal/blocklist"

	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/geoip"
	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/threat"
	"github.com/Cerothen/CMDdy/internal/waflog"
)

// testStep is one rule the simulated request passed through, in Caddy's order.
type testStep struct {
	Rule    string `json:"rule"`
	Result  string `json:"result"` // pass, block, skip, info, final
	Detail  string `json:"detail"`
	Section string `json:"section"` // where to change it
}

var privateNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.1/8", "fd00::/8", "::1/128"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

func isPrivate(ip net.IP) bool {
	for _, n := range privateNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ipMatches reports whether ip is in any token (IP, CIDR, or "private_ranges").
func ipMatches(ip net.IP, tokens []string) (bool, string) {
	for _, t := range tokens {
		t = strings.TrimSpace(t)
		switch {
		case t == "":
		case t == "private_ranges":
			if isPrivate(ip) {
				return true, "LAN / private address"
			}
		case strings.Contains(t, "/"):
			if _, n, err := net.ParseCIDR(t); err == nil && n.Contains(ip) {
				return true, t
			}
		default:
			if p := net.ParseIP(t); p != nil && p.Equal(ip) {
				return true, t
			}
		}
	}
	return false, ""
}

func splitTokens(lists ...string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, strings.Fields(strings.NewReplacer(",", " ", "\n", " ", "\r", " ").Replace(l))...)
	}
	return out
}

// pathMatches mimics Caddy's path matcher: exact, or * wildcards (which may span slashes).
func pathMatches(path string, patterns []string) (bool, string) {
	for _, p := range patterns {
		if globMatch(strings.ToLower(p), strings.ToLower(path)) {
			return true, p
		}
	}
	return false, ""
}

func globMatch(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(s, parts[i])
		if idx < 0 {
			return false
		}
		s = s[idx+len(parts[i]):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

func fileHasIP(path string, ip net.IP) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if p := net.ParseIP(strings.TrimSpace(sc.Text())); p != nil && p.Equal(ip) {
			return true
		}
	}
	return false
}

// lookupPlace reads the client's country and province from the GeoIP database.
func lookupPlace(dbPath string, ip net.IP) (country, province string, err error) {
	r, err := maxminddb.Open(dbPath)
	if err != nil {
		return "", "", err
	}
	defer r.Close()
	return geoip.Lookup(r, ip)
}

// simInput is the request the decision tree explains: typed in (live), or one recorded
// in the request history (historical, which adds its status code and time).
type simInput struct {
	IP         net.IP
	Path       string
	Method     string
	Country    string
	Province   string
	Historical bool
	Status     int
	At         time.Time
	Category   string
}

func (h *Handler) handleTestRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP        string `json:"ip"`
		Path      string `json:"path"`
		Method    string `json:"method"`
		Country   string `json:"country"`    // "CA", or with a province "CA-ON"
		Host      string `json:"host"`       // hostname, when the URL names no host id
		RequestID int64  `json:"request_id"` // a request history row to explain
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	in := simInput{Method: strings.ToUpper(strings.TrimSpace(req.Method))}
	in.Country, in.Province, _ = strings.Cut(strings.ToUpper(strings.TrimSpace(req.Country)), "-")
	var hostID int64
	if req.RequestID > 0 {
		if h.reqlog == nil {
			middleware.ErrorResponse(w, http.StatusServiceUnavailable, "the request history database is not open")
			return
		}
		e, err := h.reqlog.Get(req.RequestID)
		if err != nil || e.HostID == 0 {
			middleware.ErrorResponse(w, http.StatusNotFound, "request not found")
			return
		}
		hostID = e.HostID
		req.IP, req.Path = e.IP, e.Path
		in.Method, in.Status, in.Category, in.Historical = e.Method, e.Status, e.Category, true
		in.At = time.UnixMilli(e.TS)
		if in.Country == "" {
			in.Country, in.Province = strings.ToUpper(e.Country), e.Province
		}
	} else if r.PathValue("id") != "" {
		id, err := h.parseID(r)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
			return
		}
		hostID = id
	} else {
		name := strings.TrimSpace(req.Host)
		if name == "" {
			middleware.ErrorResponse(w, http.StatusBadRequest, "enter a hostname")
			return
		}
		if hostID = h.history.HostID(name); hostID == 0 {
			middleware.ErrorResponse(w, http.StatusNotFound, "no host serves "+name)
			return
		}
	}
	host, ok := h.loadHostForView(w, r, hostID)
	if !ok {
		return
	}
	in.IP = net.ParseIP(strings.TrimSpace(req.IP))
	if in.IP == nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "enter a valid client IP address")
		return
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	in.Path = path
	steps, verdict := h.simulate(host, in)
	var notes []string
	if host.Pending {
		notes = append(notes, "This host has saved changes that are not applied yet, so the running Caddy may still behave the old way.")
	}
	drift := in.Historical && recordedBlock(in) && !strings.HasPrefix(verdict, "Blocked") && !strings.HasPrefix(verdict, "Shows")
	if drift {
		notes = append(notes, "No rule in the current configuration blocks this request. The configuration, the GeoIP database or the ban lists may have changed since it happened ("+in.At.Local().Format("2006-01-02 15:04:05")+").")
	}
	out := map[string]interface{}{"steps": steps, "verdict": verdict, "ip": in.IP.String(), "path": path, "method": in.Method,
		"host_id": host.ID, "host_name": host.Name, "note": strings.Join(notes, " "), "drift": drift, "historical": in.Historical}
	if in.Historical {
		out["status"] = in.Status
		out["time"] = in.At
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

// recordedBlock reports whether a logged request was turned away by Caddy (a block
// marker, a rate limit, sign-in or the down page), as opposed to answered by the backend.
func recordedBlock(in simInput) bool {
	return strings.HasPrefix(in.Category, "blocked_") || in.Category == "auth" || in.Category == "outage" || in.Status == 429
}

// matchRoute returns the first enabled route whose path matcher takes path (nil = the host itself).
func (h *Handler) matchRoute(host *models.Host, path string) (*models.Route, string) {
	routes, _ := h.db.ListEnabledRoutesByHost(host.ID)
	for i := range routes {
		rt := &routes[i]
		m := strings.TrimSpace(rt.PathMatcher)
		if m == "" && rt.StripPrefix != "" {
			m = strings.TrimRight(rt.StripPrefix, "/") + "*"
		}
		if m == "" {
			continue
		}
		if rt.PathRegex {
			if re, err := regexp.Compile(m); err == nil && re.MatchString(path) {
				return rt, m
			}
			continue
		}
		if ok, _ := pathMatches(path, splitTokens(m)); ok {
			return rt, m
		}
	}
	return nil, ""
}

// wafStep explains the web application firewall. CMDdy does not run the Core Rule Set
// itself (that would need a SecLang engine); it reads the events Coraza already logged.
func (h *Handler) wafStep(host *models.Host, rt *models.Route, in simInput, add func(rule, result, detail, section string)) (bool, string) {
	w := host.WAF.Over(h.db.GetWAFSettings())
	if rt != nil {
		w = rt.WAF.Over(w)
	}
	if host.Type == "l4" || !w.On() {
		return false, ""
	}
	const sec = "Threat Blocking → Web application firewall"
	var hit *waflog.Event
	if h.waf != nil {
		for _, e := range h.waf.List(waflog.Filter{HostID: 0, Limit: 1000}, nil) {
			if (e.HostID != 0 && e.HostID != host.ID) || !net.ParseIP(e.ClientIP).Equal(in.IP) || e.Path() != in.Path {
				continue
			}
			if in.Historical && (e.Time.Sub(in.At) > time.Minute || in.At.Sub(e.Time) > time.Minute) {
				continue
			}
			ev := e
			hit = &ev
			break // newest first
		}
	}
	rules := func(e *waflog.Event) string {
		var ids []string
		for _, r := range e.Rules {
			if r.Scoring && r.ID != caddyfile.WAFMarkerRuleID {
				ids = append(ids, fmt.Sprintf("%d (%s)", r.ID, r.Msg))
			}
		}
		if len(ids) == 0 {
			return "no individual rules recorded"
		}
		if len(ids) > 4 {
			ids = append(ids[:4], fmt.Sprintf("+%d more", len(ids)-4))
		}
		return "rules " + strings.Join(ids, ", ")
	}
	switch {
	case hit != nil && hit.Blocked && w.Mode == "block":
		if in.Historical {
			add("Web application firewall", "block", fmt.Sprintf("Coraza blocked this request: anomaly score %d, %s.", hit.Score, rules(hit)), sec)
			return true, "Blocked by Web application firewall"
		}
		add("Web application firewall", "info", fmt.Sprintf("The firewall blocked this IP on this path at %s (score %d, %s). Whether it blocks again depends on the request's content.", hit.Time.Local().Format("15:04:05"), hit.Score, rules(hit)), sec)
	case hit != nil:
		add("Web application firewall", "info", fmt.Sprintf("Coraza scored this request %d (%s) but let it through%s.", hit.Score, rules(hit), map[bool]string{true: " (detection only)"}[w.Mode == "detect"]), sec)
	case w.Mode == "detect":
		add("Web application firewall", "pass", "Detection only: the firewall logs matches but never blocks.", sec)
	case in.Historical:
		add("Web application firewall", "pass", "No firewall event was recorded for this request (events are kept in memory since CMDdy started).", sec)
	default:
		add("Web application firewall", "info", fmt.Sprintf("The Core Rule Set (paranoia %d, threshold %d) inspects the request's headers and body; a typed-in test has none, so it passes here.", w.Paranoia, w.AnomalyThreshold), sec)
	}
	return false, ""
}

// healthAt returns the backend state ("up", "down" or "") of a host now, or at t.
func (h *Handler) healthAt(host *models.Host, t time.Time) string {
	if t.IsZero() {
		st := h.health.Status(host.ID)
		if st.State == "up" || st.State == "down" {
			return st.State
		}
		return ""
	}
	if ev, err := h.db.HealthEventsBefore(host.ID, t.Add(time.Second)); err == nil && ev != nil && (ev.State == "up" || ev.State == "down") {
		return ev.State
	}
	return ""
}

// simulate walks a request through the host's rules in the order of the generated
// Caddyfile: firewall, fail2ban, CrowdSec, LAN, IP rules, GeoIP, access list, rate
// limits, maintenance and down pages, sign-in, then the route and its backend. It uses
// the current saved settings and live ban lists; nothing is stored per request.
func (h *Handler) simulate(host *models.Host, in simInput) ([]testStep, string) {
	ip, path, country := in.IP, in.Path, in.Country
	var steps []testStep
	add := func(rule, result, detail, section string) {
		steps = append(steps, testStep{rule, result, detail, section})
	}
	block := func(rule, detail, section string) ([]testStep, string) {
		add(rule, "block", detail, section)
		return steps, "Blocked by " + rule
	}
	if !host.Enabled {
		return block("Host disabled", "This host is disabled, so Caddy doesn't serve it at all.", "Sites & Routes")
	}
	gs, _ := h.db.GetGlobalSettings()
	ts := models.DefaultThreatSettings()
	if gs != nil {
		ts = gs.Threat
	}
	if host.Type == "l4" {
		add("Layer 4 host", "info", "L4 hosts match raw connections; only IP rules, CrowdSec and the L4 matcher apply.", "Host editor → L4 Matching")
	}
	// The route that takes the path decides which access rules run: its own when it
	// overrides the host's, otherwise the host's.
	var rt *models.Route
	rtMatch := ""
	if host.Type != "l4" {
		rt, rtMatch = h.matchRoute(host, path)
	}
	acc := host
	if rt != nil && rt.Overrides() {
		a := host.WithAccess(rt.EffectiveAccess(host))
		acc = &a
		what := "access control and threat blocking"
		switch {
		case !rt.ThreatOverride:
			what = "access control"
		case !rt.AccessOverride:
			what = "threat blocking"
		}
		add("Route "+rtMatch, "info", "This route has its own "+what+", so its rules apply instead of the host's.", "Host editor → Routes")
	}

	// Blocking checks, in the order the generated Caddyfile runs them: the most
	// restrictive response first (abort), then 403/404, then 429.
	verdict := ""
	blockV := func(rule, detail, section string) string {
		_, v := block(rule, detail, section)
		return v
	}
	checks := map[string]func() bool{
		caddyfile.CheckFail2Ban: func() bool {
			if acc.Fail2BanEnabled && host.Type != "l4" {
				wl := whitelistTokensH(ts.IgnoreLAN, ts.IgnoreIPs, acc.Threat.IgnoreIPs)
				if m, why := ipMatches(ip, wl); m {
					add("fail2ban", "pass", "Whitelisted ("+why+"), never banned.", "Threat Blocking → fail2ban / host Threat Blocking tab")
				} else {
					banned := ""
					if list, err := h.db.ActiveBans(); err == nil {
						for _, b := range list {
							if b.Covers(ip.String()) && ((b.HostID == 0 && host.GlobalBans()) || b.HostID == host.ID) {
								left := "permanently"
								if b.ExpiresAt != nil {
									left = "for " + time.Until(*b.ExpiresAt).Round(time.Minute).String() + " more"
								}
								banned = fmt.Sprintf("Banned %s: %s", left, b.Reason)
								break
							}
						}
					}
					if banned == "" {
						if ext := h.generator.ExternalFail2BanFile(acc, gs); ext != "" && fileHasIP(ext, ip) {
							banned = "Listed in the external ban file " + ext
						}
					}
					if banned != "" {
						verdict = blockV("fail2ban", banned+". Unban it on the Threat Blocking page.", "Threat Blocking")
						return true
					}
					add("fail2ban", "pass", "Not banned.", "")
				}
			}
			return false
		},
		caddyfile.CheckCrowdSec: func() bool {
			if acc.CrowdSecEnabled {
				wl := splitTokens(ts.CrowdSecIgnoreIPs, acc.Threat.CrowdSecIgnoreIPs)
				if m, why := ipMatches(ip, wl); m {
					add("CrowdSec", "pass", "On the CrowdSec whitelist ("+why+").", "Threat Blocking → CrowdSec")
				} else if c, err := h.crowdsec(); err != nil {
					add("CrowdSec", "skip", err.Error(), "Threat Blocking → CrowdSec")
				} else {
					ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					list, err := c.Lookup(ctx, ip.String())
					cancel()
					switch {
					case err != nil:
						add("CrowdSec", "info", "Couldn't ask CrowdSec: "+err.Error(), "")
					case len(list) > 0:
						verdict = blockV("CrowdSec", fmt.Sprintf("CrowdSec has a %s decision (%s, %s left).", list[0].Type, list[0].Scenario, list[0].Duration), "Threat Blocking → CrowdSec")
						return true
					default:
						add("CrowdSec", "pass", "No CrowdSec decision for this IP.", "")
					}
				}
			}
			return false
		},
		caddyfile.CheckLAN: func() bool {
			if acc.LANOnly {
				if !isPrivate(ip) {
					verdict = blockV("LAN only", "Only LAN / private addresses may connect to this host.", "Host editor → Access Control")
					return true
				}
				add("LAN only", "pass", "The client is on the LAN.", "")
			}
			return false
		},
		caddyfile.CheckIP: func() bool {
			if acc.IPMatchType != "" && strings.TrimSpace(acc.IPMatchValues) != "" {
				var tokens []string
				src := "the list"
				if acc.IPMatchType == "remote_ip_list" {
					for _, f := range models.SplitList(acc.IPMatchValues) {
						p := f
						if !filepath.IsAbs(p) {
							p = filepath.Join(h.dataDir, p)
						}
						if data, err := os.ReadFile(p); err == nil {
							tokens = append(tokens, splitTokens(string(data))...)
						}
					}
					src = "the IP list file"
				} else {
					tokens = splitTokens(acc.IPMatchValues)
				}
				m, why := ipMatches(ip, tokens)
				switch {
				case acc.IPMatchNot && m:
					verdict = blockV("Client IP restrictions", fmt.Sprintf("The IP matches %s (%s), which is blocked.", src, why), "Host editor → Access Control")
					return true
				case !acc.IPMatchNot && !m:
					verdict = blockV("Client IP restrictions", "The IP is not in "+src+" of allowed addresses.", "Host editor → Access Control")
					return true
				default:
					add("Client IP restrictions", "pass", "Allowed by "+src+".", "")
				}
			}
			return false
		},
		caddyfile.CheckGeoIP: func() bool {
			// GeoIP (host rule, or the global one it inherits)
			geoMode, geoCountries := models.EffectiveGeoIP(acc.GeoIPMode, acc.GeoIPCountries, gs)
			if host.Type != "l4" && geoMode != "" {
				if isPrivate(ip) {
					add("GeoIP country filter", "pass", "LAN addresses always pass the country filter.", "")
				} else {
					c, prov := country, in.Province
					src := "as entered"
					if in.Historical && c != "" {
						src = "as recorded"
					}
					if c == "" {
						var err error
						c, prov, err = lookupPlace(h.generator.GeoIPDBPath(), ip)
						if err != nil {
							add("GeoIP country filter", "info", "Couldn't look up the country ("+err.Error()+"). Enter a country code to test.", "Threat Blocking → GeoIP")
						}
						src = "from the GeoIP database"
					} else if prov == "" && models.GeoHasProvinces(geoCountries) {
						// Only the country was entered or recorded: the rule may need the province, too.
						if cc, p, err := lookupPlace(h.generator.GeoIPDBPath(), ip); err == nil && cc == c {
							prov = p
						}
					}
					if c != "" {
						listed := models.GeoListed(geoCountries, c, prov)
						if prov != "" {
							c += "-" + prov
						}
						allow := geoMode == "whitelist"
						if allow != listed {
							verdict = blockV("GeoIP country filter", fmt.Sprintf("Country %s (%s) is %s.", c, src, map[bool]string{true: "not in the allowed list", false: "in the blocked list"}[allow]), "Host editor → Access Control")
							return true
						}
						add("GeoIP country filter", "pass", fmt.Sprintf("Country %s (%s) is allowed.", c, src), "")
					}
				}
			}
			return false
		},
		caddyfile.CheckACL: func() bool {
			// IP access list (first matching rule wins)
			if host.Type != "l4" && acc.AccessListID != nil {
				if st, v, done := h.simulateAccessList(*acc.AccessListID, ip, &steps); done {
					steps, verdict = st, v
					return true
				}
			}
			return false
		},
		caddyfile.CheckRateLimit: func() bool {
			if host.Type != "l4" && acc.RateLimit.Mode != "off" {
				rs := h.db.GetRateLimitSettings()
				n := 0
				if acc.RateLimit.Mode == "global" || acc.RateLimit.Mode == "both" || (acc.RateLimit.Mode == "" && rs.ApplyToAll) {
					n += len(rs.Zones)
				}
				if acc.RateLimit.Mode == "custom" || acc.RateLimit.Mode == "both" {
					n += len(acc.RateLimit.Zones)
				}
				limited := in.Historical && (in.Status == 429 || in.Category == "blocked_ratelimit")
				switch {
				case limited && n > 0:
					verdict = blockV("Rate limits", fmt.Sprintf("Caddy answered 429 Too Many Requests: the client went over one of the %d rate limit(s). Limits count live traffic, so a test can't repeat it.", n), "Access Control → Rate limits")
					return true
				case n > 0:
					add("Rate limits", "info", fmt.Sprintf("%d rate limit(s) apply; a client over a limit gets 429 Too Many Requests.", n), "Access Control → Rate limits")
				}
			}
			return false
		},
		caddyfile.CheckAppSec: func() bool {
			if host.AppSecEnabled {
				if m, why := ipMatches(ip, splitTokens(ts.CrowdSecIgnoreIPs, host.Threat.CrowdSecIgnoreIPs)); m {
					add("CrowdSec AppSec", "pass", "On the CrowdSec whitelist ("+why+").", "Threat Blocking → CrowdSec")
				} else {
					add("CrowdSec AppSec", "info", "CrowdSec's web firewall inspects the live request, so a test can't repeat it.", "Threat Blocking → CrowdSec")
				}
			}
			return false
		},
		caddyfile.CheckWAF: func() bool {
			done, v := h.wafStep(host, rt, in, add)
			verdict = v
			return done
		},
	}
	for _, c := range h.generator.CheckOrder(acc) {
		if fn := checks[c]; fn != nil && fn() {
			return steps, verdict
		}
	}

	// Maintenance page (bypass IPs still reach the site)
	if host.Type != "l4" && h.inMaintenance(host.ID) {
		if m, why := ipMatches(ip, splitTokens(host.Maintenance.Bypass)); m {
			add("Maintenance page", "pass", "The host is in maintenance, but this IP bypasses it ("+why+").", "Host editor → Monitoring")
		} else {
			add("Maintenance page", "final", "The host is in maintenance, so visitors get the maintenance page (503).", "Host editor → Monitoring")
			return steps, "Shows the maintenance page"
		}
	}

	// Backend down page
	hst := h.health.Status(host.ID)
	h.withApplied(&hst)
	if hst.PageShown && hst.PageApplied {
		add("Backend down page", "final", "The backend has been down since "+fmtTime(hst.Since)+", so visitors get the down page (503).", "Host editor → Health")
		return steps, "Shows the backend down page"
	} else if hst.State == "down" {
		add("Backend down page", "info", "The backend is down but the page isn't showing yet (waiting for the delay, turned off, or not applied).", "Host editor → Health")
	}

	// Authentication (the host's, or the route's own when it overrides)
	authName := ""
	authFail := in.Historical && (in.Status == 401 || in.Status == 403 || in.Status == 407 || in.Category == "auth")
	if host.Type != "l4" && acc.ForwardAuthID != nil {
		if st, done, verdict := h.simulateForwardAuth(*acc.ForwardAuthID, acc.AuthBypassPaths, path, &steps); done {
			return st, verdict
		}
		if m, _ := pathMatches(path, splitTokens(acc.AuthBypassPaths)); !m {
			authName = "Forward auth"
		}
	} else if host.Type != "l4" && acc.SecurityPolicyID != nil {
		pol := h.db.GetSecurityConfig().Policy(*acc.SecurityPolicyID)
		switch {
		case pol == nil:
			return block("caddy-security", "The linked policy no longer exists, so every request gets 401.", "Host editor → Access Control")
		default:
			if m, p := pathMatches(path, splitTokens(acc.AuthBypassPaths)); m {
				add("caddy-security", "pass", "The path matches the bypass "+p+", no sign-in needed.", "")
			} else {
				add("caddy-security", "info", "The visitor must sign in through the portal of policy "+pol.Name+" with an allowed role.", "Access Control → caddy-security")
				authName = "caddy-security"
			}
		}
	} else if host.Type != "l4" && acc.BasicAuthGroupID != nil {
		if m, p := pathMatches(path, splitTokens(acc.AuthBypassPaths)); m {
			add("Basic auth", "pass", "The path matches the bypass "+p+", no password needed.", "")
		} else {
			add("Basic auth", "info", "The visitor must enter a username and password from the linked group.", "Host editor → Access Control")
			authName = "Basic auth"
		}
	} else if host.Type != "l4" {
		add("Authentication", "pass", "No sign-in on this host.", "")
	}
	if authFail && authName != "" {
		return block(authName, fmt.Sprintf("The request got %d: the visitor was not signed in (or lacked the required role), so the sign-in check turned it away.", in.Status), "Host editor → Access Control")
	}

	// Routing
	if host.Type == "l4" {
		add("Destination", "final", fmt.Sprintf("Proxied to %s:%s.", host.DestHost, host.DestPort), "")
		return steps, "Allowed"
	}
	if rt != nil && rt.ForwardAuthID != nil && !rt.OwnAccess() {
		if st, done, verdict := h.simulateForwardAuth(*rt.ForwardAuthID, rt.AuthBypassPaths, path, &steps); done {
			return st, verdict
		}
		if authFail {
			if m, _ := pathMatches(path, splitTokens(rt.AuthBypassPaths)); !m {
				return block("Forward auth", fmt.Sprintf("The request got %d from this route's sign-in check.", in.Status), "Host editor → Routes")
			}
		}
	}
	dest := ""
	switch {
	case rt != nil:
		dest = routeDest(rt.Type, rt.DestScheme, rt.DestHost, rt.DestPort, rt.RootDir)
		if rt.Type == models.RouteTypeInherit {
			dest = "the host's target, " + routeDest(host.Type, host.DestScheme, host.DestHost, host.DestPort, host.RootDir)
		}
		add("Route "+rtMatch, "pass", "Handled by this route: "+dest, "Host editor → Routes")
	case host.Type != "reverse_proxy" || host.DestHost != "":
		dest = routeDest(host.Type, host.DestScheme, host.DestHost, host.DestPort, host.RootDir)
		add("Host upstream", "pass", "Handled by the host itself: "+dest, "")
	default:
		add("No handler", "block", "No route matches this path and the host has no upstream, so Caddy returns an empty response.", "Host editor → Routes")
		return steps, "No route matches"
	}

	// Backend health (now, or at the time of a recorded request)
	proxied := (rt != nil && rt.Type == "reverse_proxy") || ((rt == nil || rt.Type == models.RouteTypeInherit) && host.Type == "reverse_proxy")
	if proxied {
		state := h.healthAt(host, in.At)
		when := "now"
		if in.Historical {
			when = "at that time"
		}
		switch {
		case state == "down" && in.Historical && (in.Status == 502 || in.Status == 503 || in.Status == 504 || in.Status == 0):
			return block("Backend health", fmt.Sprintf("The backend was down %s, so Caddy answered %d.", when, in.Status), "Host editor → Health")
		case state == "down":
			add("Backend health", "info", "The backend is down "+when+"; requests get 502 Bad Gateway.", "Host editor → Health")
		case state == "up":
			add("Backend health", "pass", "The backend was up "+when+".", "")
		default:
			add("Backend health", "skip", "No health state is recorded for this backend (no active check).", "Host editor → Health")
		}
	}

	// Backend response
	if in.Historical {
		switch {
		case in.Status == 0:
			add("Backend response", "final", "The connection closed before a response was sent.", "")
			return steps, "Connection closed"
		case in.Status >= 400 && !recordedBlock(in):
			if in.Status >= 502 && in.Status <= 504 && proxied {
				add("Backend response", "block", fmt.Sprintf("Caddy answered %d: the backend could not be reached or timed out (the health check had not marked it down).", in.Status), "")
				return steps, fmt.Sprintf("Backend unreachable (%d)", in.Status)
			}
			add("Backend response", "block", fmt.Sprintf("Every Caddy check passes, so the backend application itself answered %d.", in.Status), "")
			return steps, fmt.Sprintf("Rejected by the backend application (%d)", in.Status)
		case in.Status > 0 && !recordedBlock(in):
			add("Backend response", "final", fmt.Sprintf("The backend answered %d.", in.Status), "")
		}
	} else {
		steps[len(steps)-1].Result = "final"
	}
	return steps, "Allowed"
}

// simulateAccessList runs an IP access list (first matching rule wins).
func (h *Handler) simulateAccessList(id int64, ip net.IP, steps *[]testStep) ([]testStep, string, bool) {
	add := func(rule, result, detail, section string) {
		*steps = append(*steps, testStep{rule, result, detail, section})
	}
	block := func(rule, detail, section string) ([]testStep, string, bool) {
		add(rule, "block", detail, section)
		return *steps, "Blocked by " + rule, true
	}
	al, err := h.db.GetAccessList(id)
	if err != nil {
		return block("IP access list", "The linked access list no longer exists, so everyone is denied.", "Host editor → Access Control")
	}
	for i, r := range al.Rules {
		var m bool
		var why string
		switch r.Type {
		case "any":
			m, why = true, "everyone"
		case "lan":
			m, why = isPrivate(ip), "LAN / private range"
		case "ip":
			m, why = ipMatches(ip, splitTokens(r.Value))
		case "file":
			var tokens []string
			for _, f := range strings.Split(r.Value, "\n") {
				if f = strings.TrimSpace(f); f == "" {
					continue
				}
				if !filepath.IsAbs(f) {
					f = filepath.Join(h.dataDir, f)
				}
				if data, err := os.ReadFile(f); err == nil {
					tokens = append(tokens, splitTokens(string(data))...)
				}
			}
			m, why = ipMatches(ip, tokens)
			why = "list file: " + why
		case "url":
			var tokens []string
			for _, u := range splitTokens(r.Value) {
				if data, err := os.ReadFile(blocklist.FileFor(h.dataDir, u)); err == nil {
					tokens = append(tokens, splitTokens(string(data))...)
				}
			}
			m, why = ipMatches(ip, tokens)
			why = "downloaded list: " + why
		case "host":
			add(fmt.Sprintf("Access list %q rule %d", al.Name, i+1), "info", "Hostname rule ("+strings.ReplaceAll(r.Value, "\n", ", ")+"): Caddy resolves it when the request arrives, so it can't be tested here; treated as no match.", "")
			continue
		}
		if m {
			label := fmt.Sprintf("Access list %q rule %d", al.Name, i+1)
			if r.Action == "deny" {
				return block(label, fmt.Sprintf("The client matches (%s) and the rule denies it.", why), "Access Control → IP access lists")
			}
			add(label, "pass", fmt.Sprintf("The client matches (%s) and the rule allows it.", why), "")
			return nil, "", false
		}
	}
	if al.DefaultAction == "deny" {
		return block(fmt.Sprintf("Access list %q", al.Name), "No rule matches the client and the list denies everyone else.", "Access Control → IP access lists")
	}
	add(fmt.Sprintf("Access list %q", al.Name), "pass", "No rule matches; the list allows everyone else.", "")
	return nil, "", false
}

func (h *Handler) simulateForwardAuth(faID int64, bypass, path string, steps *[]testStep) ([]testStep, bool, string) {
	fa, err := h.db.GetForwardAuth(faID)
	if err != nil {
		*steps = append(*steps, testStep{"Forward auth", "info", "The linked provider no longer exists.", "Access Control"})
		return nil, false, ""
	}
	if st, ok := h.health.Providers()[fa.ID]; ok {
		h.withApplied(&st)
		if st.PageShown && st.PageApplied {
			*steps = append(*steps, testStep{"Sign-in unavailable page", "final", fa.Name + " is down, so visitors get the sign-in unavailable page (503).", "Access Control"})
			return *steps, true, "Shows the sign-in unavailable page"
		}
		if st.State == "down" {
			*steps = append(*steps, testStep{"Forward auth server", "info", fa.Name + " is not answering (" + st.LastError + "). Visitors get an error until it's back.", "Access Control"})
		}
	}
	if ok, p := pathMatches(path, splitTokens(fa.ProxyPaths)); ok {
		*steps = append(*steps, testStep{"Auth pass-through " + p, "final", "This path is sent straight to " + fa.Name + " (login and callback pages).", "Access Control"})
		return *steps, true, "Handled by the auth server"
	}
	if ok, p := pathMatches(path, splitTokens(bypass)); ok {
		*steps = append(*steps, testStep{"Forward auth", "pass", "The path matches the bypass " + p + ", no sign-in needed.", ""})
		return nil, false, ""
	}
	*steps = append(*steps, testStep{"Forward auth", "info", "The visitor must be signed in to " + fa.Name + " (" + fa.URL + "); otherwise they are sent to its login page.", "Host editor → Access Control"})
	return nil, false, ""
}

func routeDest(typ, scheme, host, port, root string) string {
	switch typ {
	case "static":
		return "static files from " + root
	case models.TypeRedirect:
		return "a redirect"
	case "custom":
		return "custom Caddyfile code"
	}
	if host == "" {
		return "nothing configured"
	}
	if scheme == "" {
		scheme = "http"
	}
	if port != "" {
		return fmt.Sprintf("proxied to %s://%s:%s", scheme, host, port)
	}
	return fmt.Sprintf("proxied to %s://%s", scheme, host)
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return "a moment ago"
	}
	return t.Local().Format("2006-01-02 15:04")
}

// whitelistTokensH mirrors the generator's whitelist for fail2ban.
func whitelistTokensH(lan bool, lists ...string) []string {
	out := threat.Hostnames.Expand(strings.Join(splitTokens(lists...), "\n"))
	if lan {
		out = append(out, "private_ranges")
	}
	return out
}

// handleTestUpstream checks a host's backend using the values in the editor (saved or not):
// a TCP connect to every upstream, plus the host's health check when one is configured.
func (h *Handler) handleTestUpstream(w http.ResponseWriter, r *http.Request) {
	var ho models.Host
	if err := json.NewDecoder(r.Body).Decode(&ho); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ho.Enabled = true
	gs := h.db.GetHealthSettings()
	type probe struct {
		Kind   string  `json:"kind"`
		Target string  `json:"target"`
		OK     bool    `json:"ok"`
		Ms     float64 `json:"ms"`
		Error  string  `json:"error,omitempty"`
	}
	out := []probe{}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	tcp := ho
	tcp.Health.Mode = models.HealthTCP
	tcp.Health.Target = ""
	tc := health.Effective(&tcp, gs)
	if tc.Timeout <= 0 || tc.Timeout > 5*time.Second {
		tc.Timeout = 5 * time.Second
	}
	for _, t := range tc.Targets {
		one := tc
		one.Targets = []string{t}
		res := health.CheckOnce(ctx, one)
		out = append(out, probe{Kind: "tcp", Target: t, OK: res.OK, Ms: res.Ms, Error: res.Error})
	}
	hc := health.Effective(&ho, gs)
	if hc.Mode != models.HealthOff && hc.Mode != models.HealthTCP {
		if hc.Timeout <= 0 || hc.Timeout > 10*time.Second {
			hc.Timeout = 10 * time.Second
		}
		for _, t := range hc.Targets {
			one := hc
			one.Targets = []string{t}
			res := health.CheckOnce(ctx, one)
			out = append(out, probe{Kind: hc.Mode, Target: t, OK: res.OK, Ms: res.Ms, Error: res.Error})
		}
	}
	if len(out) == 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "enter a destination host first")
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"results": out})
}
