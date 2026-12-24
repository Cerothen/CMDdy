package handlers

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/certs"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/reqlog"
)

// statsOpts selects what buildStats returns.
type statsOpts struct {
	types     map[string]bool // global groups
	hostTypes map[string]bool // per-host groups
	global    bool            // include the "global" object
	hosts     bool            // include the "hosts" list
	hostIDs   map[int64]bool  // only these hosts (nil = every allowed host)
	allowed   func(*models.Host) bool
	hostAPI   bool // apply each host's own statistics API setting
	settings  bool // caller may see settings-level data (the tunnel)
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

// buildStats collects the current statistics. It is shared by the dashboard and the
// statistics API.
func (h *Handler) buildStats(o statsOpts, apiGlobal map[string]bool) map[string]any {
	out := map[string]any{"generated_at": time.Now().UTC().Format(time.RFC3339)}
	all, _ := h.db.ListHosts()
	var hosts []models.Host
	for i := range all {
		hst := &all[i]
		if o.allowed != nil && !o.allowed(hst) {
			continue
		}
		if o.hostIDs != nil && !o.hostIDs[hst.ID] {
			continue
		}
		hosts = append(hosts, *hst)
	}
	visible := map[int64]bool{}
	for _, hst := range hosts {
		visible[hst.ID] = true
	}
	site := map[int64]models.SiteStats{}
	if o.types["traffic"] || o.types["performance"] || o.hostTypes["traffic"] || o.hostTypes["performance"] {
		for _, s := range h.supervisor.SiteStats(hosts) {
			site[s.HostID] = s
		}
	}
	healthAll := h.health.All()
	dayAgo := time.Now().Add(-24 * time.Hour).UnixMilli()
	var threat *struct {
		blocked, failures map[int64]int
	}
	sumThreat := h.threat.Summary()
	threat = &struct{ blocked, failures map[int64]int }{sumThreat.BlockedByHost, sumThreat.FailuresByHost}

	if o.global {
		g := map[string]any{}
		if o.types["caddy"] {
			st := h.supervisor.Status()
			gs, _ := h.db.GetGlobalSettings()
			pending := 0
			for _, hst := range hosts {
				if hst.Pending {
					pending++
				}
			}
			c := map[string]any{"running": st.Running, "pid": st.PID, "pending_changes": (gs != nil && gs.PendingReload) || pending > 0,
				"pending_hosts": pending, "hosts_total": len(hosts)}
			if st.Running {
				c["started_at"] = st.StartedAt
				c["uptime_sec"] = int64(time.Since(st.StartedAt).Seconds())
			}
			enabled := 0
			for _, hst := range hosts {
				if hst.Enabled {
					enabled++
				}
			}
			c["hosts_enabled"] = enabled
			g["caddy"] = c
		}
		if o.types["traffic"] {
			t := map[string]any{}
			if m, err := h.metrics.Fetch(); err == nil {
				t["total_requests"] = int64(m.TotalRequests)
				t["active_connections"] = int64(m.ActiveConnections)
				t["in_flight_requests"] = int64(m.InFlightRequests)
				t["bytes_in"] = int64(m.TotalBytesRead)
				t["bytes_out"] = int64(m.TotalBytesWritten)
				t["bytes_total"] = int64(m.TotalBytesRead + m.TotalBytesWritten)
			} else {
				t["error"] = "Caddy metrics unavailable: " + err.Error()
			}
			g["traffic"] = t
		}
		if o.types["performance"] {
			p := h.profiler.Fetch()
			perf := map[string]any{"available": p.Available}
			if p.Available {
				perf["avg_latency_ms"] = round1(p.AvgRequestLatencyMs)
				perf["goroutines"] = int64(p.Goroutines)
				perf["heap_bytes"] = int64(p.HeapAllocBytes)
				perf["resident_memory_bytes"] = int64(p.ResidentMemBytes)
				perf["cpu_seconds_total"] = round1(p.CPUSecondsTotal)
				perf["gc_count"] = int64(p.GCCount)
			} else if p.Error != "" {
				perf["error"] = p.Error
			}
			g["performance"] = perf
		}
		if o.types["health"] {
			up, down, unknown := 0, 0, 0
			var downNames []string
			for _, hst := range hosts {
				st, ok := healthAll[hst.ID]
				if !ok || st.State == "off" || st.Mode == models.HealthOff || !hst.Enabled {
					continue
				}
				switch st.State {
				case "up":
					up++
				case "down":
					down++
					downNames = append(downNames, hst.Name)
				default:
					unknown++
				}
			}
			if downNames == nil {
				downNames = []string{}
			}
			g["health"] = map[string]any{"checked": up + down + unknown, "up": up, "down": down, "unknown": unknown, "down_hosts": downNames}
		}
		if o.types["threats"] {
			blocked, failures := 0, 0
			for id, n := range sumThreat.BlockedByHost {
				if visible[id] {
					blocked += n
				}
			}
			for id, n := range sumThreat.FailuresByHost {
				if visible[id] {
					failures += n
				}
			}
			g["threats"] = map[string]any{"engine_enabled": sumThreat.EngineEnabled, "active_bans": sumThreat.ActiveBans,
				"permanent_bans": sumThreat.PermanentBans, "bans_last_24h": sumThreat.BansLast24h,
				"blocked_requests": blocked, "auth_failures": failures, "hosts_protected": sumThreat.HostsProtected}
		}
		if o.types["requests"] {
			g["requests"] = h.requestStats(hostIDList(hosts), dayAgo)
		}
		if o.types["certificates"] {
			g["certificates"] = h.certStats(hosts, o.hostIDs == nil && o.allowed == nil)
		}
		if o.types["tunnel"] && o.settings {
			g["tunnel"] = h.tunnelStats()
		}
		out["global"] = g
	}

	if o.hosts {
		list := []map[string]any{}
		for _, hst := range hosts {
			allow := func(t string) bool {
				if !o.hostTypes[t] {
					return false
				}
				if o.hostAPI {
					return hst.StatsAPI.Allows(t, apiGlobal)
				}
				return true
			}
			if o.hostAPI && hst.StatsAPI.Mode == "off" {
				continue
			}
			e := map[string]any{"id": hst.ID, "name": hst.Name, "hostnames": splitHostnames(hst.Hostnames), "type": hst.Type, "enabled": hst.Enabled}
			s := site[hst.ID]
			if allow("traffic") {
				e["traffic"] = map[string]any{"requests": int64(s.Accesses), "bytes": int64(s.Bandwidth), "last_access": s.LastAccess}
			}
			if allow("performance") {
				e["performance"] = map[string]any{"avg_latency_ms": round1(s.AvgLatencyMs), "server_errors": int64(s.Errors)}
			}
			if allow("health") {
				hs := map[string]any{"state": "off"}
				if st, ok := healthAll[hst.ID]; ok && st.Mode != models.HealthOff {
					hs = map[string]any{"state": st.State, "last_ms": round1(st.LastMs), "since": st.Since, "last_error": st.LastError}
				}
				e["health"] = hs
			}
			if allow("threats") {
				e["threats"] = map[string]any{"blocked_requests": threat.blocked[hst.ID], "auth_failures": threat.failures[hst.ID]}
			}
			if allow("requests") {
				e["requests"] = h.requestStats([]int64{hst.ID}, dayAgo)
			}
			list = append(list, e)
		}
		out["hosts"] = list
	}
	return out
}

func hostIDList(hs []models.Host) []int64 {
	out := make([]int64, 0, len(hs))
	for _, x := range hs {
		out = append(out, x.ID)
	}
	return out
}

func splitHostnames(s string) []string {
	out := []string{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// reqStatsTTL is how long request history totals are reused: open dashboards ask every few
// seconds, and 24 hours of history can be a lot of rows to count.
const reqStatsTTL = 30 * time.Second

// reqStatsCache keeps recent requestStats answers per set of hosts.
type reqStatsCache struct {
	mu sync.Mutex // held while counting, so viewers share one query
	m  map[string]reqStatsEntry
}

type reqStatsEntry struct {
	at    time.Time
	stats map[string]any // read-only once stored
}

func (c *reqStatsCache) clear() {
	c.mu.Lock()
	c.m = nil
	c.mu.Unlock()
}

// requestStats summarises request history for the last 24 hours (at most reqStatsTTL old).
func (h *Handler) requestStats(hostIDs []int64, from int64) map[string]any {
	if h.reqlog == nil {
		return map[string]any{"available": false}
	}
	if len(hostIDs) == 0 {
		return map[string]any{"available": true, "window": "24h", "total": 0}
	}
	c := &h.reqStats
	c.mu.Lock()
	defer c.mu.Unlock()
	key := fmt.Sprint(hostIDs)
	if e, ok := c.m[key]; ok && time.Since(e.at) < reqStatsTTL {
		return e.stats
	}
	s, err := h.reqlog.Totals(reqlog.Filter{From: from, HostIDs: hostIDs})
	if err != nil {
		return map[string]any{"available": false, "error": err.Error()}
	}
	var blocked, s4, s5 int64
	for cat, n := range s.Categories {
		if strings.HasPrefix(cat, "blocked") {
			blocked += n
		}
	}
	for status, n := range s.Statuses {
		switch status / 100 {
		case 5:
			s5 += n
		case 4:
			s4 += n
		}
	}
	out := map[string]any{"available": true, "window": "24h", "total": s.Total, "permitted": s.Total - blocked, "blocked": blocked,
		"server_errors": s5, "client_errors": s4, "avg_ms": round1(s.AvgMs), "p95_ms": round1(s.P95Ms), "by_outcome": s.Categories}
	if c.m == nil {
		c.m = map[string]reqStatsEntry{}
	}
	for k, e := range c.m {
		if time.Since(e.at) >= reqStatsTTL {
			delete(c.m, k)
		}
	}
	c.m[key] = reqStatsEntry{at: time.Now(), stats: out}
	return out
}

// certStats counts certificates (all of them, or the ones covering the given hosts).
func (h *Handler) certStats(hosts []models.Host, all bool) map[string]any {
	list, err := certs.List(h.certStorage().Dir)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	total, expiring, expired := 0, 0, 0
	soonest := -1
	soonestName := ""
	for _, c := range list {
		names := c.Names
		if len(names) == 0 {
			names = []string{c.Subject}
		}
		if !all && len(hostRefsCovered(hosts, names)) == 0 {
			continue
		}
		total++
		switch c.Status {
		case "expiring":
			expiring++
		case "expired":
			expired++
		}
		if c.Status != "expired" && (soonest < 0 || c.DaysLeft < soonest) {
			soonest, soonestName = c.DaysLeft, strings.Join(names, ", ")
		}
	}
	m := map[string]any{"total": total, "expiring": expiring, "expired": expired}
	if soonest >= 0 {
		m["next_expiry_days"] = soonest
		m["next_expiry_names"] = soonestName
	}
	return m
}

func (h *Handler) tunnelStats() map[string]any {
	ts := h.db.GetTunnelSettings()
	if !ts.Enabled {
		return map[string]any{"enabled": false, "state": "off"}
	}
	st := h.tunnel.Status()
	m := map[string]any{"enabled": true, "state": st.State, "client": st.Client, "remote": ts.Host,
		"connect_ms": round1(st.ConnectMs), "reconnects": st.Restarts, "probe_avg_ms": round1(st.ProbeAvgMs),
		"probe_p95_ms": round1(st.ProbeP95Ms), "probe_loss_pct": round1(st.ProbeLossPct), "forwards": st.Forwards,
		"open_connections": st.ActiveConns, "connections_total": st.TotalConns, "bytes_in": st.BytesIn, "bytes_out": st.BytesOut, "rate_in_bps": st.RateIn, "rate_out_bps": st.RateOut, "latency_alert": st.LatencyAlert,
		"keepalive_ms": round1(st.KeepAliveMs), "passing_client_ips": st.PassingIPs && len(st.IPPorts) > 0}
	if !st.Since.IsZero() {
		m["connected_since"] = st.Since
		m["uptime_sec"] = int64(time.Since(st.Since).Seconds())
	}
	if st.LastError != "" {
		m["last_error"] = st.LastError
	}
	if st.Hint != "" {
		m["hint"] = st.Hint
	}
	if n := len(st.Failures); n > 0 {
		m["last_drop"] = st.Failures[n-1]
	}
	return m
}

// ---------- dashboard ----------

// handleDashboardStats returns the global statistics the dashboard shows (for the hosts the
// user can see).
func (h *Handler) handleDashboardStats(w http.ResponseWriter, r *http.Request) {
	all := map[string]bool{}
	for _, t := range models.StatsTypes {
		all[t] = true
	}
	all["traffic"], all["performance"] = false, false // the dashboard reads these live from Caddy
	sess := h.session(r)
	canSettings := sess != nil && (sess.Role == "admin" || h.auth.Can(sess, "settings", "view"))
	vis := h.visibleHostIDs(r)
	admin := isAdminReq(r)
	o := statsOpts{types: all, hostTypes: map[string]bool{}, global: true, settings: canSettings,
		allowed: func(x *models.Host) bool { return admin || vis[x.ID] }}
	if admin {
		o.allowed = nil
	}
	middleware.JSONResponse(w, http.StatusOK, h.buildStats(o, nil))
}

// ---------- statistics API ----------

// StatsAPIPath is where the statistics answer: part of the automation API.
const StatsAPIPath = "/api/stats"

var statsThrottle = &failThrottle{fails: map[string][]time.Time{}}

func newToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "cmddy_" + hex.EncodeToString(b)
}

func requestToken(r *http.Request) string {
	if a := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(a), "bearer ") {
		return strings.TrimSpace(a[7:])
	}
	if t := r.Header.Get("X-API-Token"); t != "" {
		return t
	}
	return r.URL.Query().Get("token")
}

func clientIPAllowed(r *http.Request, list string) bool {
	if strings.TrimSpace(list) == "" {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, v := range models.SplitList(list) {
		if _, n, err := net.ParseCIDR(v); err == nil && n.Contains(ip) {
			return true
		}
		if x := net.ParseIP(v); x != nil && x.Equal(ip) {
			return true
		}
	}
	return false
}

// isStatsKeyRequest reports whether the request carries the static statistics key rather
// than a session or a personal API token (those start with cmddy_pat_).
func isStatsKeyRequest(r *http.Request) bool {
	tok := requestToken(r)
	return tok != "" && !strings.HasPrefix(tok, "cmddy_pat_")
}

// statsKeyOr answers requests that carry the static read-only statistics key itself and
// passes everything else (sessions, personal API tokens) on to next.
func (h *Handler) statsKeyOr(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isStatsKeyRequest(r) {
			h.ServeStatsAPI(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ServeStatsAPI answers GET /api/stats?token=...&scope=global|hosts|all&host=<id or name>&types=a,b
// for the static read-only statistics key (Settings > Monitoring > Statistics API). The key
// only reads the statistics groups chosen there and never any other API.
func (h *Handler) ServeStatsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		middleware.ErrorResponse(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	if h.serveOPNsenseStats(w, r) {
		return
	}
	s := h.db.GetStatsAPISettings()
	if !s.Enabled || s.Token == "" {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "the global statistics key is turned off; use a personal API token")
		return
	}
	if !clientIPAllowed(r, s.AllowedIPs) {
		middleware.ErrorResponse(w, http.StatusForbidden, "this address may not use the statistics key")
		return
	}
	if wait := statsThrottle.blocked(r, "statsapi"); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		middleware.ErrorResponse(w, http.StatusTooManyRequests, "too many requests with a wrong token")
		return
	}
	tok := requestToken(r)
	if subtle.ConstantTimeCompare([]byte(tok), []byte(s.Token)) != 1 {
		statsThrottle.fail(r, "statsapi")
		middleware.ErrorResponse(w, http.StatusUnauthorized, "missing or wrong API token")
		return
	}
	// Hosts that opted out never appear, also not in the global totals' host counts.
	h.serveStats(w, r, s.Types, s.HostTypes, func(x *models.Host) bool { return x.StatsAPI.Mode != "off" })
}

// handleStatsAPI answers GET /api/stats for signed-in users and personal API tokens: every
// statistics group, limited to the hosts the account may see.
func (h *Handler) handleStatsAPI(w http.ResponseWriter, r *http.Request) {
	all, allHost := map[string]bool{}, map[string]bool{}
	for _, t := range models.StatsTypes {
		all[t] = true
	}
	for _, t := range models.HostStatsTypes {
		allHost[t] = true
	}
	var allowed func(*models.Host) bool
	if !isAdminReq(r) {
		vis := h.visibleHostIDs(r)
		allowed = func(x *models.Host) bool { return vis[x.ID] }
	}
	h.serveStats(w, r, all, allHost, allowed)
}

// serveStats parses the query and writes the statistics as JSON or Prometheus text.
func (h *Handler) serveStats(w http.ResponseWriter, r *http.Request, types, hostTypes map[string]bool, allowed func(*models.Host) bool) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	scope := strings.ToLower(q.Get("scope"))
	if scope == "" {
		scope = "all"
	}
	if scope != "all" && scope != "global" && scope != "hosts" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "scope must be all, global or hosts")
		return
	}
	want := map[string]bool{}
	for _, t := range strings.Split(q.Get("types"), ",") {
		if t = strings.TrimSpace(strings.ToLower(t)); t != "" {
			want[t] = true
		}
	}
	pick := func(avail map[string]bool, order []string) map[string]bool {
		out := map[string]bool{}
		for _, t := range order {
			if avail[t] && (len(want) == 0 || want[t]) {
				out[t] = true
			}
		}
		return out
	}
	for t := range want {
		known := false
		for _, x := range append(append([]string{}, models.StatsTypes...), models.HostStatsTypes...) {
			if x == t {
				known = true
			}
		}
		if !known {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("unknown type %q (use %s)", t, strings.Join(models.StatsTypes, ", ")))
			return
		}
	}
	o := statsOpts{types: pick(types, models.StatsTypes), hostTypes: pick(hostTypes, models.HostStatsTypes),
		global: scope != "hosts", hosts: scope != "global", hostAPI: true, settings: true}
	visible := func(x *models.Host) bool {
		return x.StatsAPI.Mode != "off" && (allowed == nil || allowed(x))
	}
	if hv := strings.TrimSpace(q.Get("host")); hv != "" {
		hosts, _ := h.db.ListHosts()
		o.hostIDs = map[int64]bool{}
		for _, v := range strings.Split(hv, ",") {
			v = strings.ToLower(strings.TrimSpace(v))
			for i := range hosts {
				x := &hosts[i]
				if !visible(x) {
					continue // left out of the API: answers like an unknown host
				}
				if strconv.FormatInt(x.ID, 10) == v || strings.ToLower(x.Name) == v {
					o.hostIDs[x.ID] = true
				}
				for _, n := range splitHostnames(x.Hostnames) {
					if strings.ToLower(n) == v {
						o.hostIDs[x.ID] = true
					}
				}
			}
		}
		if len(o.hostIDs) == 0 {
			middleware.ErrorResponse(w, http.StatusNotFound, "no host matches "+hv)
			return
		}
		if q.Get("scope") == "" {
			o.global = false // asking for a host means that host only, unless scope says otherwise
		}
	}
	o.allowed = visible
	out := h.buildStats(o, hostTypes)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/metrics") || strings.EqualFold(q.Get("format"), "prometheus") {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(statsPrometheus(out)))
		return
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// ---------- settings ----------

type statsAPIView struct {
	models.StatsAPISettings
	Path         string   `json:"path"`
	AllTypes     []string `json:"all_types"`
	AllHostTypes []string `json:"all_host_types"`
	TokenSet     bool     `json:"token_set"`
	TokenShown   string   `json:"token_shown"`
}

func (h *Handler) statsAPIView() statsAPIView {
	s := h.db.GetStatsAPISettings()
	v := statsAPIView{StatsAPISettings: s, Path: StatsAPIPath, AllTypes: models.StatsTypes, AllHostTypes: models.HostStatsTypes, TokenSet: s.Token != ""}
	v.TokenShown = s.Token
	v.StatsAPISettings.Token = ""
	return v
}

// Only admins read or change the API settings (the token is shown to them).
func (h *Handler) handleGetStatsAPI(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.statsAPIView())
}

func (h *Handler) handleSaveStatsAPI(w http.ResponseWriter, r *http.Request) {
	var in models.StatsAPISettings
	if err := decodeJSON(r, &in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	old := h.db.GetStatsAPISettings()
	in.Token = old.Token
	if in.Enabled && in.Token == "" {
		in.Token = newToken()
	}
	for _, v := range models.SplitList(in.AllowedIPs) {
		if net.ParseIP(v) == nil {
			if _, _, err := net.ParseCIDR(v); err != nil {
				middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("%q is not an IP address or CIDR range", v))
				return
			}
		}
	}
	if err := h.db.SaveStatsAPISettings(in); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	var on []string
	for _, t := range models.StatsTypes {
		if in.Normalized().Types[t] {
			on = append(on, t)
		}
	}
	sort.Strings(on)
	h.auditLog(r, "stats_api_settings", fmt.Sprintf("Statistics API %s (groups: %s)", map[bool]string{true: "on", false: "off"}[in.Enabled], strings.Join(on, ", ")))
	middleware.JSONResponse(w, http.StatusOK, h.statsAPIView())
}

func (h *Handler) handleNewStatsToken(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetStatsAPISettings()
	s.Token = newToken()
	if err := h.db.SaveStatsAPISettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "stats_api_token", "Statistics API token replaced (the old one stops working)")
	middleware.JSONResponse(w, http.StatusOK, h.statsAPIView())
}
