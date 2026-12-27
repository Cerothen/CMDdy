// Package threat is CMDdy's built-in fail2ban: it watches Caddy's access logs,
// bans clients that fail too often, and writes the ban files that the caddy-fail2ban
// plugin enforces.
package threat

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// BanFile is the file the engine writes for a host (read by the fail2ban matcher).
func BanFile(dataDir string, hostID int64) string {
	return filepath.Join(dataDir, "fail2ban", fmt.Sprintf("host-%d.ips", hostID))
}

type failKey struct {
	host int64
	ip   string
}

// Event is something the engine did or saw, for the dashboard.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // ban, unban, blocked
	IP     string    `json:"ip"`
	HostID int64     `json:"host_id"`
	Detail string    `json:"detail"`
}

// Engine is the ban engine.
type Engine struct {
	db      *database.DB
	dataDir string

	mu        sync.Mutex
	failures  map[failKey][]time.Time
	hosts     []models.Host
	settings  models.ThreatSettings
	active    []models.Ban
	loadedAt  time.Time
	blocked   map[int64]int // requests from banned IPs per host since start
	failCount map[int64]int // failures counted per host since start
	events    []Event
	written   map[string]string      // ban file -> content last written
	scans     map[string]*scanTrack  // by address, or by network when addresses are grouped
	good      map[string][]time.Time // latest successful requests per address (ScannerPolicy.SpareActive)
	started   time.Time

	// supported reports whether the running Caddy build has caddy-fail2ban (have) and
	// whether that is known yet (known). Nil means always supported.
	supported     func() (have, known bool)
	pluginMissing bool // the Caddy build is known to lack caddy-fail2ban: nothing is enforced

	// OnBan is called (in its own goroutine) after a ban is recorded.
	OnBan func(models.Ban)
	// OnRangesChange is called (in its own goroutine) when the active banned CIDR ranges
	// change: Caddy enforces them from its configuration, so it needs a reload.
	OnRangesChange func()
	// OnWhitelistChange is called (in its own goroutine) when a hostname in the fail2ban
	// whitelist resolves to different addresses: they are in the Caddyfile, so Caddy needs a reload.
	OnWhitelistChange func()
	rangeSig          string
	rangeSigSet       bool
}

// rangeSignature lists the active range bans (with their hosts) in a stable order.
func rangeSignature(active []models.Ban, now time.Time) string {
	var parts []string
	for _, b := range active {
		if b.IsRange() && b.Active(now) {
			parts = append(parts, fmt.Sprintf("%d %s", b.HostID, b.IP))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// NewEngine creates an engine; call Run to start its maintenance loop.
func NewEngine(db *database.DB, dataDir string) *Engine {
	return &Engine{db: db, dataDir: dataDir, failures: map[failKey][]time.Time{}, blocked: map[int64]int{},
		failCount: map[int64]int{}, written: map[string]string{}, scans: map[string]*scanTrack{},
		good: map[string][]time.Time{}, started: time.Now()}
}

// SetSupported tells the engine how to check that Caddy has the caddy-fail2ban plugin.
// While Caddy is known to lack it, bans can't be enforced, so the engine stops watching
// the log, writes no ban files and reports itself inactive.
func (e *Engine) SetSupported(fn func() (have, known bool)) {
	e.mu.Lock()
	e.supported = fn
	e.mu.Unlock()
}

// PluginMissing reports whether Caddy is known to lack caddy-fail2ban (as of the last refresh).
func (e *Engine) PluginMissing() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pluginMissing
}

// Run refreshes state, expires bans and keeps ban files current until stop is closed.
func (e *Engine) Run(stop <-chan struct{}) {
	e.Refresh()
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	prune := time.NewTicker(6 * time.Hour)
	defer prune.Stop()
	names := time.NewTicker(HostRefresh)
	defer names.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			e.Refresh()
			e.mu.Lock()
			e.pruneScansLocked(time.Now(), false)
			e.mu.Unlock()
		case <-prune.C:
			e.db.PruneBans(time.Now().AddDate(0, 0, -90))
		case <-names.C:
			if Hostnames.Refresh() {
				e.mu.Lock()
				fn := e.OnWhitelistChange
				e.mu.Unlock()
				if fn != nil {
					go fn()
				}
			}
		}
	}
}

// Refresh reloads hosts, settings and active bans, and rewrites ban files that changed.
func (e *Engine) Refresh() {
	hosts, _ := e.db.ListHosts()
	for i := range hosts {
		hosts[i] = e.db.HostWithRouteAccess(hosts[i]) // a route's own fail2ban uses the host's ban file
	}
	gs, err := e.db.GetGlobalSettings()
	settings := models.DefaultThreatSettings()
	if err == nil && gs != nil {
		settings = gs.Threat
	}
	active, _ := e.db.ActiveBans()
	// Track the whitelist's hostnames: look up new ones, forget removed ones.
	Hostnames.Keep(settings.IgnoreIPs)
	Hostnames.Expand(settings.IgnoreIPs)
	e.mu.Lock()
	fn := e.supported
	e.mu.Unlock()
	missing := false
	if fn != nil {
		have, known := fn()
		missing = known && !have
	}
	e.mu.Lock()
	e.hosts, e.settings, e.active, e.loadedAt = hosts, settings, active, time.Now()
	sig := rangeSignature(active, e.loadedAt)
	rangesChanged := e.rangeSigSet && sig != e.rangeSig
	e.rangeSig, e.rangeSigSet = sig, true
	onRanges := e.OnRangesChange
	if missing && !e.pluginMissing {
		// Drop half-counted failures so they don't carry over once Caddy has the plugin.
		e.failures, e.scans = map[failKey][]time.Time{}, map[string]*scanTrack{}
	}
	e.pluginMissing = missing
	e.mu.Unlock()
	if !missing {
		e.writeFiles()
	}
	if rangesChanged && onRanges != nil {
		go onRanges()
	}
}

func (e *Engine) writeFiles() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := os.MkdirAll(filepath.Join(e.dataDir, "fail2ban"), 0o755); err != nil {
		return
	}
	now := time.Now()
	// Host 0 is the catch-all sites for unknown hostnames: they block the global bans.
	ids := []int64{0}
	global := map[int64]bool{0: true} // whether a host takes the bans of every host
	for _, h := range e.hosts {
		if h.Fail2BanEnabled && h.Type != "l4" {
			ids = append(ids, h.ID)
			global[h.ID] = h.GlobalBans()
		}
	}
	for _, id := range ids {
		set := map[string]bool{}
		for _, b := range e.active {
			// caddy-fail2ban matches exact addresses only: ranges go in the Caddyfile.
			if b.Active(now) && !b.IsRange() && ((b.HostID == 0 && global[id]) || b.HostID == id) {
				set[b.IP] = true
			}
		}
		ips := make([]string, 0, len(set))
		for ip := range set {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		content := strings.Join(ips, "\n")
		if content != "" {
			content += "\n"
		}
		path := BanFile(e.dataDir, id)
		if prev, ok := e.written[path]; ok && prev == content {
			continue
		}
		if cur, err := os.ReadFile(path); err == nil && string(cur) == content {
			e.written[path] = content
			continue
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			continue
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			continue
		}
		e.written[path] = content
	}
}

type accessLog struct {
	Logger  string `json:"logger"`
	Status  int    `json:"status"`
	Request struct {
		RemoteIP string              `json:"remote_ip"`
		Host     string              `json:"host"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
}

func hostOnly(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return strings.Trim(h, "[]")
}

func hostMatches(pattern, host string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	p = strings.TrimPrefix(strings.TrimPrefix(p, "https://"), "http://")
	if i := strings.IndexAny(p, ":/"); i >= 0 {
		p = p[:i]
	}
	if p == host {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		dot := strings.Index(host, ".")
		return dot > 0 && host[dot+1:] == p[2:]
	}
	return false
}

func (e *Engine) hostFor(name string) *models.Host {
	for i := range e.hosts {
		h := &e.hosts[i]
		if !h.Enabled || h.Type == "l4" {
			continue
		}
		for _, hn := range models.SplitList(h.Hostnames) {
			if hostMatches(hn, name) {
				return h
			}
		}
	}
	return nil
}

// PolicyFor returns the effective ban policy of a host.
func PolicyFor(h *models.Host, ts models.ThreatSettings) models.BanPolicy {
	p := ts.Policy
	if h != nil && h.Threat.OverridePolicy {
		p = h.Threat.Policy
	}
	if p.MaxRetry <= 0 {
		p.MaxRetry = 5
	}
	if p.FindTime <= 0 {
		p.FindTime = 600
	}
	return p
}

// Ignored reports whether ip is on a whitelist (entries are IPs, CIDRs or hostnames, one per line).
func Ignored(ip string, lan bool, lists ...string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return true
	}
	if lan && (parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast()) {
		return true
	}
	for _, l := range lists {
		for _, entry := range Hostnames.Expand(l) {
			if strings.Contains(entry, "/") {
				if _, n, err := net.ParseCIDR(entry); err == nil && n.Contains(parsed) {
					return true
				}
			} else if other := net.ParseIP(entry); other != nil && other.Equal(parsed) {
				return true
			}
		}
	}
	return false
}

func statusMatches(codes string, status int) bool {
	s := strconv.Itoa(status)
	for _, c := range models.SplitList(strings.ReplaceAll(codes, " ", "\n")) {
		c = strings.ToLower(c)
		if c == s {
			return true
		}
		if len(c) == 3 && strings.HasSuffix(c, "xx") && len(s) == 3 && s[0] == c[0] {
			return true
		}
	}
	return false
}

// wildMatch matches s against a pattern where * matches any run of characters.
func wildMatch(pattern, s string) bool {
	parts := strings.Split(strings.ToLower(pattern), "*")
	s = strings.ToLower(s)
	if len(parts) == 1 {
		return s == parts[0]
	}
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

func pathMatches(patterns, uri string) bool {
	p := uri
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	for _, pat := range models.SplitList(patterns) {
		if wildMatch(pat, p) {
			return true
		}
	}
	return false
}

func (e *Engine) bannedLocked(ip string, hostID int64, now time.Time) bool {
	for _, b := range e.active {
		if b.Covers(ip) && (b.HostID == 0 || b.HostID == hostID) && b.Active(now) {
			return true
		}
	}
	return false
}

// HandleLogLine inspects one line of Caddy output.
func (e *Engine) HandleLogLine(line string) {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "{") || !strings.Contains(t, "http.log.access") {
		return
	}
	var entry accessLog
	if json.Unmarshal([]byte(t), &entry) != nil || !strings.HasPrefix(entry.Logger, "http.log.access") {
		return
	}
	ip := entry.Request.RemoteIP
	now := time.Now()

	e.mu.Lock()
	if time.Since(e.loadedAt) > time.Minute {
		e.mu.Unlock()
		e.Refresh()
		e.mu.Lock()
	}
	if !e.settings.EngineEnabled || e.pluginMissing {
		e.mu.Unlock()
		return
	}
	h := e.hostFor(hostOnly(entry.Request.Host))
	var hostID int64
	hostIgnore := ""
	if h != nil {
		hostID, hostIgnore = h.ID, h.Threat.IgnoreIPs
		if h.Fail2BanIgnored() {
			e.mu.Unlock()
			return
		}
	}
	if e.bannedLocked(ip, hostID, now) {
		if h != nil && h.Fail2BanEnabled {
			e.blocked[h.ID]++
		}
		e.mu.Unlock()
		return
	}
	if Ignored(ip, e.settings.IgnoreLAN, e.settings.IgnoreIPs, hostIgnore) {
		e.mu.Unlock()
		return
	}
	// Scanner detection looks at every host that doesn't turn fail2ban off, and at unknown names.
	req := scanRequest{ip: ip, known: h != nil, target: strings.ToLower(entry.Request.Host), uri: entry.Request.URI,
		agent: strings.Join(entry.Request.Headers["User-Agent"], " "), status: entry.Status}
	if why := e.scanLocked(req, now); why != "" {
		// A network keeps its count, so its next address that adds to it is banned too.
		delete(e.scans, ip)
		settings := e.settings
		e.mu.Unlock()
		where := "an unknown hostname"
		if h != nil {
			where = h.Name
		}
		dur := e.banDuration(ip, settings.Scanner.BanTime, settings, now)
		_, _ = e.Ban(ip, 0, fmt.Sprintf("Scanner: %s on %s", why, where), "scanner", dur, 0)
		return
	}
	// A ban for one host does nothing on a host that only monitors.
	if h == nil || !h.Fail2BanCounts() || (!h.Fail2BanEnabled && e.settings.BanScope == "host") {
		e.mu.Unlock()
		return
	}
	pol := PolicyFor(h, e.settings)
	reason := ""
	switch {
	case pol.Paths != "" && pathMatches(pol.Paths, entry.Request.URI):
		reason = "watched path " + entry.Request.URI
	case statusMatches(pol.StatusCodes, entry.Status):
		reason = fmt.Sprintf("HTTP %d", entry.Status)
	default:
		e.mu.Unlock()
		return
	}
	e.failCount[h.ID]++
	scope := h.ID
	if e.settings.BanScope != "host" {
		scope = 0
	}
	k := failKey{host: scope, ip: ip}
	window := now.Add(-time.Duration(pol.FindTime) * time.Second)
	list := e.failures[k][:0]
	for _, ts := range e.failures[k] {
		if ts.After(window) {
			list = append(list, ts)
		}
	}
	list = append(list, now)
	e.failures[k] = list
	if len(list) < pol.MaxRetry {
		e.mu.Unlock()
		return
	}
	delete(e.failures, k)
	settings := e.settings
	e.mu.Unlock()

	dur := e.banDuration(ip, pol.BanTime, settings, now)
	detail := fmt.Sprintf("%d failures in %s on %s (last: %s)", len(list), (time.Duration(pol.FindTime) * time.Second).String(), h.Name, reason)
	_, _ = e.Ban(ip, scope, detail, "auto", dur, len(list))
}

// Ban blocks ip on hostID (0 = every fail2ban host) for dur (0 = permanent).
func (e *Engine) Ban(ip string, hostID int64, reason, source string, dur time.Duration, failures int) (models.Ban, error) {
	target, err := models.NormalizeBanTarget(ip)
	if err != nil {
		return models.Ban{}, err
	}
	b := models.Ban{IP: target, HostID: hostID, Reason: reason, Source: source, Failures: failures, CreatedAt: time.Now()}
	if dur > 0 {
		t := b.CreatedAt.Add(dur)
		b.ExpiresAt = &t
	}
	id, err := e.db.CreateBan(&b)
	if err != nil {
		return b, err
	}
	b.ID = id
	e.addEvent(Event{Time: b.CreatedAt, Kind: "ban", IP: b.IP, HostID: hostID, Detail: reason})
	e.Refresh()
	if fn := e.OnBan; fn != nil {
		go fn(b)
	}
	return b, nil
}

// Unban lifts the bans of ip (hostID < 0 = all) and forgets its recent failures.
func (e *Engine) Unban(ip string, hostID int64, by string) (int64, error) {
	ip = strings.TrimSpace(ip)
	if t, err := models.NormalizeBanTarget(ip); err == nil {
		ip = t
	}
	n, err := e.db.Unban(ip, hostID, by)
	if err != nil {
		return 0, err
	}
	e.mu.Lock()
	for k := range e.failures {
		if k.ip == ip {
			delete(e.failures, k)
		}
	}
	delete(e.scans, ip)
	delete(e.scans, e.settings.Scanner.Group(ip)) // or its next request would ban it again
	e.mu.Unlock()
	e.addEvent(Event{Time: time.Now(), Kind: "unban", IP: ip, HostID: hostID, Detail: "by " + by})
	e.Refresh()
	return n, nil
}

// UnbanID lifts a single ban.
func (e *Engine) UnbanID(id int64, by string) error {
	if err := e.db.UnbanID(id, by); err != nil {
		return err
	}
	e.addEvent(Event{Time: time.Now(), Kind: "unban", Detail: fmt.Sprintf("ban #%d by %s", id, by)})
	e.Refresh()
	return nil
}

func (e *Engine) addEvent(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
	if len(e.events) > 200 {
		e.events = e.events[len(e.events)-200:]
	}
}

// Watching is an IP that has failures but is not banned yet.
type Watching struct {
	IP       string `json:"ip"`
	HostID   int64  `json:"host_id"`
	Failures int    `json:"failures"`
	MaxRetry int    `json:"max_retry"`
}

// Summary is the engine state for the dashboard and the threat page.
type Summary struct {
	EngineEnabled  bool             `json:"engine_enabled"`
	PluginMissing  bool             `json:"plugin_missing"` // Caddy lacks caddy-fail2ban: bans are not enforced
	ActiveBans     int              `json:"active_bans"`
	PermanentBans  int              `json:"permanent_bans"`
	BansLast24h    int              `json:"bans_last_24h"`
	BlockedByHost  map[int64]int    `json:"blocked_by_host"`
	FailuresByHost map[int64]int    `json:"failures_by_host"`
	BlockedTotal   int              `json:"blocked_total"`
	FailuresTotal  int              `json:"failures_total"`
	Watching       []Watching       `json:"watching"`
	Events         []Event          `json:"events"`
	Since          time.Time        `json:"since"`
	HostsProtected int              `json:"hosts_protected"`
	TopIPs         []map[string]any `json:"top_ips"`
}

// Summary returns counters and recent activity.
func (e *Engine) Summary() Summary {
	day, _ := e.db.BansSince(time.Now().Add(-24 * time.Hour))
	e.mu.Lock()
	defer e.mu.Unlock()
	s := Summary{EngineEnabled: e.settings.EngineEnabled && !e.pluginMissing, PluginMissing: e.pluginMissing, BlockedByHost: map[int64]int{}, FailuresByHost: map[int64]int{}, Since: e.started}
	now := time.Now()
	for _, b := range e.active {
		if b.Active(now) {
			s.ActiveBans++
			if b.ExpiresAt == nil {
				s.PermanentBans++
			}
		}
	}
	s.BansLast24h = len(day)
	counts := map[string]int{}
	for _, b := range day {
		counts[b.IP]++
	}
	for ip, n := range counts {
		s.TopIPs = append(s.TopIPs, map[string]any{"ip": ip, "bans": n})
	}
	sort.Slice(s.TopIPs, func(i, j int) bool { return s.TopIPs[i]["bans"].(int) > s.TopIPs[j]["bans"].(int) })
	if len(s.TopIPs) > 5 {
		s.TopIPs = s.TopIPs[:5]
	}
	for k, v := range e.blocked {
		s.BlockedByHost[k] = v
		s.BlockedTotal += v
	}
	for k, v := range e.failCount {
		s.FailuresByHost[k] = v
		s.FailuresTotal += v
	}
	for _, h := range e.hosts {
		if !e.pluginMissing && h.Enabled && h.Fail2BanEnabled && h.Type != "l4" {
			s.HostsProtected++
		}
	}
	for k, list := range e.failures {
		var hp *models.Host
		for i := range e.hosts {
			if e.hosts[i].ID == k.host {
				hp = &e.hosts[i]
			}
		}
		window := now.Add(-time.Duration(PolicyFor(hp, e.settings).FindTime) * time.Second)
		n := 0
		for _, ts := range list {
			if ts.After(window) {
				n++
			}
		}
		if n > 0 {
			s.Watching = append(s.Watching, Watching{IP: k.ip, HostID: k.host, Failures: n, MaxRetry: PolicyFor(hp, e.settings).MaxRetry})
		}
	}
	sort.Slice(s.Watching, func(i, j int) bool { return s.Watching[i].Failures > s.Watching[j].Failures })
	if len(s.Watching) > 20 {
		s.Watching = s.Watching[:20]
	}
	for i := len(e.events) - 1; i >= 0 && len(s.Events) < 15; i-- {
		s.Events = append(s.Events, e.events[i])
	}
	return s
}
