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
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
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

// lookupCountry reads the client's country from the GeoIP database.
func lookupCountry(dbPath string, ip net.IP) (string, error) {
	r, err := maxminddb.Open(dbPath)
	if err != nil {
		return "", err
	}
	defer r.Close()
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := r.Lookup(ip, &rec); err != nil {
		return "", err
	}
	return rec.Country.ISOCode, nil
}

func (h *Handler) handleTestRequest(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostForView(w, r, id)
	if !ok {
		return
	}
	var req struct {
		IP      string `json:"ip"`
		Path    string `json:"path"`
		Country string `json:"country"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ip := net.ParseIP(strings.TrimSpace(req.IP))
	if ip == nil {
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
	steps, verdict := h.simulate(host, ip, path, strings.ToUpper(strings.TrimSpace(req.Country)))
	note := ""
	if host.Pending {
		note = "This host has saved changes that are not applied yet, so the running Caddy may still behave the old way."
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"steps": steps, "verdict": verdict, "ip": ip.String(), "path": path, "note": note})
}

// simulate walks a request through the host's rules in the order of the generated Caddyfile.
// It uses the saved settings (which may differ from the running config until applied).
func (h *Handler) simulate(host *models.Host, ip net.IP, path, country string) ([]testStep, string) {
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

	// fail2ban
	if host.Fail2BanEnabled && host.Type != "l4" {
		wl := whitelistTokensH(ts.IgnoreLAN, ts.IgnoreIPs, host.Threat.IgnoreIPs)
		if m, why := ipMatches(ip, wl); m {
			add("fail2ban", "pass", "Whitelisted ("+why+"), never banned.", "Threat Blocking → fail2ban / host Threat Blocking tab")
		} else {
			banned := ""
			if list, err := h.db.ActiveBans(); err == nil {
				for _, b := range list {
					if net.ParseIP(b.IP).Equal(ip) && (b.HostID == 0 || b.HostID == host.ID) {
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
				if ext := h.generator.ExternalFail2BanFile(host, gs); ext != "" && fileHasIP(ext, ip) {
					banned = "Listed in the external ban file " + ext
				}
			}
			if banned != "" {
				return block("fail2ban", banned+". Unban it on the Threat Blocking page.", "Threat Blocking")
			}
			add("fail2ban", "pass", "Not banned.", "")
		}
	}

	// CrowdSec
	if host.CrowdSecEnabled {
		wl := splitTokens(ts.CrowdSecIgnoreIPs, host.Threat.CrowdSecIgnoreIPs)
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
				return block("CrowdSec", fmt.Sprintf("CrowdSec has a %s decision (%s, %s left).", list[0].Type, list[0].Scenario, list[0].Duration), "Threat Blocking → CrowdSec")
			default:
				add("CrowdSec", "pass", "No CrowdSec decision for this IP.", "")
			}
		}
	}

	// LAN only
	if host.LANOnly {
		if !isPrivate(ip) {
			return block("LAN only", "Only LAN / private addresses may connect to this host.", "Host editor → Access Control")
		}
		add("LAN only", "pass", "The client is on the LAN.", "")
	}

	// IP matcher
	if host.IPMatchType != "" && strings.TrimSpace(host.IPMatchValues) != "" {
		var tokens []string
		src := "the list"
		if host.IPMatchType == "remote_ip_list" {
			for _, f := range models.SplitList(host.IPMatchValues) {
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
			tokens = splitTokens(host.IPMatchValues)
		}
		m, why := ipMatches(ip, tokens)
		switch {
		case host.IPMatchNot && m:
			return block("Client IP restrictions", fmt.Sprintf("The IP matches %s (%s), which is blocked.", src, why), "Host editor → Access Control")
		case !host.IPMatchNot && !m:
			return block("Client IP restrictions", "The IP is not in "+src+" of allowed addresses.", "Host editor → Access Control")
		default:
			add("Client IP restrictions", "pass", "Allowed by "+src+".", "")
		}
	}

	// GeoIP
	gsGeo, _ := h.db.GetGlobalSettings()
	geoMode, geoCountries := models.EffectiveGeoIP(host.GeoIPMode, host.GeoIPCountries, gsGeo)
	if host.Type != "l4" && geoMode != "" {
		if isPrivate(ip) {
			add("GeoIP country filter", "pass", "LAN addresses always pass the country filter.", "")
		} else {
			c := country
			src := "as entered"
			if c == "" {
				var err error
				c, err = lookupCountry(h.generator.GeoIPDBPath(), ip)
				if err != nil {
					add("GeoIP country filter", "info", "Couldn't look up the country ("+err.Error()+"). Enter a country code to test.", "Threat Blocking → GeoIP")
				}
				src = "from the GeoIP database"
			}
			if c != "" {
				listed := false
				for _, x := range models.SplitList(strings.ToUpper(geoCountries)) {
					if x == c {
						listed = true
					}
				}
				allow := geoMode == "whitelist"
				if allow != listed {
					return block("GeoIP country filter", fmt.Sprintf("Country %s (%s) is %s.", c, src, map[bool]string{true: "not in the allowed list", false: "in the blocked list"}[allow]), "Host editor → Access Control")
				}
				add("GeoIP country filter", "pass", fmt.Sprintf("Country %s (%s) is allowed.", c, src), "")
			}
		}
	}

	// IP access list (first matching rule wins)
	if host.Type != "l4" && host.AccessListID != nil {
		if al, err := h.db.GetAccessList(*host.AccessListID); err != nil {
			return block("IP access list", "The linked access list no longer exists, so everyone is denied.", "Host editor → Access Control")
		} else {
			decided := ""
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
					decided = r.Action
					label := fmt.Sprintf("Access list %q rule %d", al.Name, i+1)
					if r.Action == "deny" {
						return block(label, fmt.Sprintf("The client matches (%s) and the rule denies it.", why), "Access Control → IP access lists")
					}
					add(label, "pass", fmt.Sprintf("The client matches (%s) and the rule allows it.", why), "")
					break
				}
			}
			if decided == "" {
				if al.DefaultAction == "deny" {
					return block(fmt.Sprintf("Access list %q", al.Name), "No rule matches the client and the list denies everyone else.", "Access Control → IP access lists")
				}
				add(fmt.Sprintf("Access list %q", al.Name), "pass", "No rule matches; the list allows everyone else.", "")
			}
		}
	}

	// Rate limits
	if host.Type != "l4" && host.RateLimit.Mode != "off" {
		rs := h.db.GetRateLimitSettings()
		n := 0
		if host.RateLimit.Mode == "global" || host.RateLimit.Mode == "both" || (host.RateLimit.Mode == "" && rs.ApplyToAll) {
			n += len(rs.Zones)
		}
		if host.RateLimit.Mode == "custom" || host.RateLimit.Mode == "both" {
			n += len(host.RateLimit.Zones)
		}
		if n > 0 {
			add("Rate limits", "info", fmt.Sprintf("%d rate limit(s) apply; a client over a limit gets 429 Too Many Requests.", n), "Access Control → Rate limits")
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

	// Authentication (host level)
	authDone := false
	if host.Type != "l4" && host.ForwardAuthID != nil {
		if st, done, verdict := h.simulateForwardAuth(*host.ForwardAuthID, host.AuthBypassPaths, path, &steps); done {
			return st, verdict
		}
		authDone = true
	} else if host.Type != "l4" && host.SecurityPolicyID != nil {
		pol := h.db.GetSecurityConfig().Policy(*host.SecurityPolicyID)
		switch {
		case pol == nil:
			return block("caddy-security", "The linked policy no longer exists, so every request gets 401.", "Host editor → Access Control")
		default:
			if m, p := pathMatches(path, splitTokens(host.AuthBypassPaths)); m {
				add("caddy-security", "pass", "The path matches the bypass "+p+", no sign-in needed.", "")
			} else {
				add("caddy-security", "info", "The visitor must sign in through the portal of policy "+pol.Name+" with an allowed role.", "Access Control → caddy-security")
			}
		}
		authDone = true
	} else if host.Type != "l4" && host.BasicAuthGroupID != nil {
		if m, p := pathMatches(path, splitTokens(host.AuthBypassPaths)); m {
			add("Basic auth", "pass", "The path matches the bypass "+p+", no password needed.", "")
		} else {
			add("Basic auth", "info", "The visitor must enter a username and password from the linked group.", "Host editor → Access Control")
		}
		authDone = true
	}
	if !authDone && host.Type != "l4" {
		add("Authentication", "pass", "No sign-in on this host.", "")
	}

	// Routing
	if host.Type == "l4" {
		add("Destination", "final", fmt.Sprintf("Proxied to %s:%s.", host.DestHost, host.DestPort), "")
		return steps, "Allowed"
	}
	routes, _ := h.db.ListEnabledRoutesByHost(host.ID)
	for _, rt := range routes {
		m := strings.TrimSpace(rt.PathMatcher)
		if m == "" && rt.StripPrefix != "" {
			m = strings.TrimRight(rt.StripPrefix, "/") + "*"
		}
		if m == "" {
			continue
		}
		if ok, _ := pathMatches(path, splitTokens(m)); ok {
			if rt.ForwardAuthID != nil {
				if st, done, verdict := h.simulateForwardAuth(*rt.ForwardAuthID, rt.AuthBypassPaths, path, &steps); done {
					return st, verdict
				}
			}
			add("Route "+m, "final", "Handled by this route: "+routeDest(rt.Type, rt.DestScheme, rt.DestHost, rt.DestPort, rt.RootDir), "Host editor → Routes")
			return steps, "Allowed"
		}
	}
	if hasRoot := host.Type != "reverse_proxy" || host.DestHost != ""; hasRoot {
		add("Host upstream", "final", "Handled by the host itself: "+routeDest(host.Type, host.DestScheme, host.DestHost, host.DestPort, host.RootDir), "")
		return steps, "Allowed"
	}
	add("No handler", "block", "No route matches this path and the host has no upstream, so Caddy returns an empty response.", "Host editor → Routes")
	return steps, "No route matches"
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
	out := splitTokens(lists...)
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
