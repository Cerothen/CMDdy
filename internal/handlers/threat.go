package handlers

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/geoip"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/threat"
)

func (h *Handler) userName(r *http.Request) string {
	if s := middleware.GetUserFromContext(r); s != nil {
		return s.Username
	}
	return "system"
}

func (h *Handler) threatSettings() (models.ThreatSettings, *models.GlobalSettings) {
	gs, err := h.db.GetGlobalSettings()
	if err != nil || gs == nil {
		return models.DefaultThreatSettings(), nil
	}
	return gs.Threat, gs
}

func maskThreat(ts models.ThreatSettings) models.ThreatSettings {
	if ts.CrowdSecMachinePassword != "" {
		ts.CrowdSecMachinePassword = secretMask
	}
	if ts.MaxMindLicenseKey != "" {
		ts.MaxMindLicenseKey = secretMask
	}
	return ts
}

// validList checks that every entry of a one-per-line list is an IP or CIDR.
func validList(name, s string) (string, error) {
	var out []string
	for _, v := range models.SplitList(strings.ReplaceAll(s, " ", "\n")) {
		if strings.Contains(v, "/") {
			if _, _, err := net.ParseCIDR(v); err != nil {
				return "", fmt.Errorf("%s: %q is not a valid CIDR range", name, v)
			}
		} else if net.ParseIP(v) == nil {
			return "", fmt.Errorf("%s: %q is not a valid IP address", name, v)
		}
		out = append(out, v)
	}
	return strings.Join(out, "\n"), nil
}

// validNeverBanList checks the global fail2ban whitelist: IP addresses, CIDR ranges or
// hostnames (looked up by the ban engine every 10 minutes).
func validNeverBanList(s string) (string, error) {
	var out []string
	for _, v := range models.SplitList(strings.ReplaceAll(s, " ", "\n")) {
		if !threat.IsHostname(v) {
			if _, err := validList("fail2ban whitelist", v); err != nil {
				return "", fmt.Errorf("fail2ban whitelist: %q is not a valid IP address, CIDR range or hostname", v)
			}
		}
		out = append(out, v)
	}
	return strings.Join(out, "\n"), nil
}

// validTrustedProxies checks the trusted proxy list: IPs, CIDR ranges and private_ranges.
func validTrustedProxies(s string) (string, error) {
	var out, rest []string
	for _, v := range models.SplitList(strings.ReplaceAll(s, " ", "\n")) {
		if v == "private_ranges" {
			out = append(out, v)
		} else {
			rest = append(rest, v)
		}
	}
	ips, err := validList("Trusted proxies", strings.Join(rest, "\n"))
	if err != nil {
		return "", err
	}
	if ips != "" {
		out = append(out, ips)
	}
	return strings.Join(out, "\n"), nil
}

func validPolicy(p *models.BanPolicy) error {
	if p.MaxRetry < 1 || p.MaxRetry > 1000 {
		return fmt.Errorf("allowed failures must be between 1 and 1000")
	}
	if p.FindTime < 10 || p.FindTime > 7*86400 {
		return fmt.Errorf("the counting window must be between 10 seconds and 7 days")
	}
	if p.BanTime < 0 || p.BanTime > 365*86400 {
		return fmt.Errorf("ban time must be between 0 (permanent) and 365 days")
	}
	var codes []string
	for _, c := range models.SplitList(strings.ReplaceAll(p.StatusCodes, " ", "\n")) {
		c = strings.ToLower(c)
		ok := len(c) == 3 && c[0] >= '1' && c[0] <= '5'
		if ok && !strings.HasSuffix(c, "xx") {
			_, err := strconv.Atoi(c)
			ok = err == nil
		}
		if !ok {
			return fmt.Errorf("%q is not a status code (use e.g. 401, 403 or 4xx)", c)
		}
		codes = append(codes, c)
	}
	p.StatusCodes = strings.Join(codes, "\n")
	p.Paths = strings.Join(models.SplitList(p.Paths), "\n")
	if p.StatusCodes == "" && p.Paths == "" {
		return fmt.Errorf("give at least one status code or path that counts as a failure")
	}
	return nil
}

// validScanner normalises the scanner detection options.
func validScanner(sc *models.ScannerPolicy) error {
	if sc.Window < 10 || sc.Window > 86400 {
		return fmt.Errorf("the scanner counting window must be between 10 seconds and 1 day")
	}
	for _, n := range []*int{&sc.ProbeHits, &sc.NotFound, &sc.UnknownHosts} {
		if *n < 0 || *n > 10000 {
			return fmt.Errorf("scanner thresholds must be between 0 (off) and 10000")
		}
	}
	if sc.BanTime < 0 {
		sc.BanTime = 0
	}
	if sc.GroupPrefix != 0 && (sc.GroupPrefix < 8 || sc.GroupPrefix > 32) {
		return fmt.Errorf("scanner address grouping must be off (0) or a prefix length from 8 to 32")
	}
	sc.ProbePaths = strings.Join(models.SplitList(sc.ProbePaths), "\n")
	agents := threat.AgentList(sc.Agents)
	for _, a := range agents {
		if threat.MatchesBrowser(a) {
			return fmt.Errorf("scanner agent %q also matches normal browsers: use a more specific name", a)
		}
	}
	sc.Agents = strings.Join(agents, "\n")
	probes := sc.ProbeHits > 0 && (sc.ProbePaths != "" || sc.MissingPHP)
	if sc.Enabled && !probes && sc.NotFound == 0 && sc.UnknownHosts == 0 && (!sc.BanAgents || sc.Agents == "") {
		return fmt.Errorf("scanner detection is on but every check is off: set at least one threshold or ban known scanner agents")
	}
	return nil
}

func (h *Handler) handleGetThreatSettings(w http.ResponseWriter, r *http.Request) {
	ts, _ := h.threatSettings()
	middleware.JSONResponse(w, http.StatusOK, maskThreat(ts))
}

func (h *Handler) handleSaveThreatSettings(w http.ResponseWriter, r *http.Request) {
	prev, _ := h.threatSettings()
	ts := prev
	if err := decodeJSON(r, &ts); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if ts.CrowdSecMachinePassword == secretMask {
		ts.CrowdSecMachinePassword = prev.CrowdSecMachinePassword
	}
	if ts.MaxMindLicenseKey == secretMask {
		ts.MaxMindLicenseKey = prev.MaxMindLicenseKey
	}
	var err error
	if err = validPolicy(&ts.Policy); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if ts.IgnoreIPs, err = validNeverBanList(ts.IgnoreIPs); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if ts.CrowdSecIgnoreIPs, err = validList("CrowdSec whitelist", ts.CrowdSecIgnoreIPs); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if ts.BanScope != "host" {
		ts.BanScope = "all"
	}
	if err = validScanner(&ts.Scanner); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if ts.MaxBanTime < 0 {
		ts.MaxBanTime = 0
	}
	ts.Fail2BanResponse = models.BlockResponse(ts.Fail2BanResponse, "abort")
	ts.CrowdSecResponse = models.BlockResponse(ts.CrowdSecResponse, "403")
	ts.GeoIPResponse = models.BlockResponse(ts.GeoIPResponse, "403")
	ts.CrowdSecBanDuration = strings.TrimSpace(ts.CrowdSecBanDuration)
	if ts.CrowdSecBanDuration == "" {
		ts.CrowdSecBanDuration = "4h"
	}
	if _, err := time.ParseDuration(ts.CrowdSecBanDuration); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "CrowdSec ban duration must look like 4h, 30m or 168h")
		return
	}
	ts.CrowdSecMachineID = strings.TrimSpace(ts.CrowdSecMachineID)
	ts.MaxMindAccountID = strings.TrimSpace(ts.MaxMindAccountID)
	if !slices.Contains(models.GeoIPUpdateChoices, ts.GeoIPUpdateDays) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "GeoIP updates: pick every 1, 4, 7, 14 or 30 days, or never")
		return
	}
	// Whitelists and the engine switch are written into the Caddyfile.
	caddyfileChanged := ts.IgnoreIPs != prev.IgnoreIPs || ts.IgnoreLAN != prev.IgnoreLAN ||
		ts.CrowdSecIgnoreIPs != prev.CrowdSecIgnoreIPs || ts.EngineEnabled != prev.EngineEnabled ||
		ts.Fail2BanResponse != prev.Fail2BanResponse || ts.CrowdSecResponse != prev.CrowdSecResponse ||
		ts.LogsUnknownHosts() != prev.LogsUnknownHosts()
	if err := h.db.SaveThreatSettings(ts, caddyfileChanged); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ts.GeoIPResponse != prev.GeoIPResponse {
		// Any host can use the country filter (globally or its own).
		caddyfileChanged = true
		_ = h.db.SetPendingReload(true)
		_ = h.db.MarkAllHostsPending()
	}
	h.threat.Refresh()
	h.auditLog(r, "threat_settings_update", fmt.Sprintf("Updated threat blocking settings (max retry %d, window %ds, ban %ds, scope %s)",
		ts.Policy.MaxRetry, ts.Policy.FindTime, ts.Policy.BanTime, ts.BanScope))
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"settings": maskThreat(ts), "pending": caddyfileChanged})
}

// ---------- fail2ban (built-in engine) ----------

func (h *Handler) banVisible(r *http.Request, b models.Ban, hosts map[int64]bool) bool {
	return isAdminReq(r) || b.HostID == 0 || hosts[b.HostID]
}

func (h *Handler) visibleHostIDs(r *http.Request) map[int64]bool {
	m := map[int64]bool{}
	for _, host := range h.visibleHosts(r) {
		m[host.ID] = true
	}
	return m
}

func (h *Handler) handleListBans(w http.ResponseWriter, r *http.Request) {
	var list []models.Ban
	var err error
	if r.URL.Query().Get("history") == "1" {
		list, err = h.db.RecentBans(300)
	} else {
		list, err = h.db.ActiveBans()
	}
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	vis := h.visibleHostIDs(r)
	hostFilter, _ := strconv.ParseInt(r.URL.Query().Get("host_id"), 10, 64)
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip != "" && net.ParseIP(ip) == nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "enter a valid IP address")
		return
	}
	out := []models.Ban{}
	for _, b := range list {
		if !h.banVisible(r, b, vis) {
			continue
		}
		if hostFilter > 0 && b.HostID != 0 && b.HostID != hostFilter {
			continue
		}
		if ip != "" && !threat.Ignored(ip, false, b.IP) { // b.IP is an address or a range
			continue
		}
		out = append(out, b)
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

// canUnbanAll: the "unblock only" permission (or Threat Blocking edit) lifts bans on any host.
func (h *Handler) canUnbanAll(r *http.Request) bool {
	sess := middleware.GetUserFromContext(r)
	return sess != nil && (isAdminReq(r) || h.auth.HasFlag(sess, models.FlagUnban) || h.auth.Can(sess, "threats", "edit"))
}

func (h *Handler) checkHostEdit(r *http.Request, hostID int64) error {
	if hostID == 0 {
		if !isAdminReq(r) && !h.auth.CanEditHost(middleware.GetUserFromContext(r), "") && !canEditGlobalReq(r) {
			return fmt.Errorf("only editors can ban on every host")
		}
		return nil
	}
	host, err := h.db.GetHost(hostID)
	if err != nil {
		return fmt.Errorf("host not found")
	}
	if !h.canEditHost(r, host) {
		return fmt.Errorf("you cannot edit this host")
	}
	return nil
}

func canEditGlobalReq(r *http.Request) bool {
	s := middleware.GetUserFromContext(r)
	return s != nil && (s.Role == "admin" || s.Role == "editor")
}

func (h *Handler) handleCreateBan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP       string `json:"ip"`
		HostID   int64  `json:"host_id"`
		Duration int    `json:"duration"` // seconds, 0 = permanent
		Reason   string `json:"reason"`
		// Extend pushes out the end of the IP's active ban by Duration (from its current
		// end, or now if that is sooner) instead of adding a second ban.
		Extend bool `json:"extend"`
		// ID picks the active ban to extend; its IP and host replace ip and host_id.
		ID int64 `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if h.threat.PluginMissing() {
		middleware.ErrorResponse(w, http.StatusConflict, "this Caddy build lacks caddy-fail2ban, so bans can't be enforced: add it in the Build Center")
		return
	}
	if req.Extend && req.ID > 0 {
		b, ok := h.activeBan(req.ID)
		if !ok {
			middleware.ErrorResponse(w, http.StatusNotFound, "ban not found or already lifted")
			return
		}
		req.IP, req.HostID = b.IP, b.HostID
	}
	if err := h.checkHostEdit(r, req.HostID); err != nil {
		middleware.ErrorResponse(w, http.StatusForbidden, err.Error())
		return
	}
	if req.Extend {
		if b, ok := h.extendBan(req.IP, req.HostID, req.ID, req.Duration); ok {
			h.auditLog(r, "ban_extend", fmt.Sprintf("Extended the ban of %s (host %d) by %ds", b.IP, b.HostID, req.Duration))
			middleware.JSONResponse(w, http.StatusOK, b)
			return
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "manual ban"
	}
	b, err := h.threat.Ban(req.IP, req.HostID, reason+" (by "+h.userName(r)+")", "manual", time.Duration(req.Duration)*time.Second, 0)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auditLog(r, "ban_create", fmt.Sprintf("Banned %s (host %d, %ds): %s", b.IP, req.HostID, req.Duration, reason))
	middleware.JSONResponse(w, http.StatusCreated, b)
}

// activeBan returns the active ban with this id.
func (h *Handler) activeBan(id int64) (models.Ban, bool) {
	list, err := h.db.ActiveBans()
	if err != nil {
		return models.Ban{}, false
	}
	for _, b := range list {
		if b.ID == id {
			return b, true
		}
	}
	return models.Ban{}, false
}

// extendBan moves the end of ip's active ban (on hostID, or a ban on every host; only
// ban id when id > 0) out by dur seconds; dur 0 makes it permanent. ok is false when
// ip has no active ban.
func (h *Handler) extendBan(ip string, hostID, id int64, dur int) (models.Ban, bool) {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil {
		return models.Ban{}, false
	}
	list, err := h.db.ActiveBans()
	if err != nil {
		return models.Ban{}, false
	}
	for _, b := range list {
		if (id > 0 && b.ID != id) || !net.ParseIP(b.IP).Equal(p) || (b.HostID != 0 && b.HostID != hostID) {
			continue
		}
		if b.ExpiresAt != nil {
			if dur <= 0 {
				b.ExpiresAt = nil
			} else {
				from := time.Now()
				if b.ExpiresAt.After(from) {
					from = *b.ExpiresAt
				}
				t := from.Add(time.Duration(dur) * time.Second)
				b.ExpiresAt = &t
			}
			if err := h.db.SetBanExpiry(b.ID, b.ExpiresAt); err != nil {
				return models.Ban{}, false
			}
			h.threat.Refresh()
		}
		return b, true
	}
	return models.Ban{}, false
}

func (h *Handler) handleUnban(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP     string `json:"ip"`
		ID     int64  `json:"id"`
		HostID *int64 `json:"host_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.ID > 0 {
		target, ok := h.activeBan(req.ID)
		if !ok {
			middleware.ErrorResponse(w, http.StatusNotFound, "ban not found or already lifted")
			return
		}
		if err := h.checkHostEdit(r, target.HostID); err != nil && !h.canUnbanAll(r) {
			middleware.ErrorResponse(w, http.StatusForbidden, err.Error())
			return
		}
		if err := h.threat.UnbanID(req.ID, h.userName(r)); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.auditLog(r, "ban_remove", fmt.Sprintf("Unbanned %s (ban #%d)", target.IP, req.ID))
		middleware.JSONResponse(w, http.StatusOK, map[string]int64{"lifted": 1})
		return
	}
	hostID := int64(-1)
	if req.HostID != nil {
		hostID = *req.HostID
	}
	unbanAll := h.canUnbanAll(r)
	if hostID < 0 && !canEditGlobalReq(r) && !unbanAll {
		middleware.ErrorResponse(w, http.StatusForbidden, "only editors can unban on every host")
		return
	}
	if hostID >= 0 && !unbanAll {
		if err := h.checkHostEdit(r, hostID); err != nil {
			middleware.ErrorResponse(w, http.StatusForbidden, err.Error())
			return
		}
	}
	n, err := h.threat.Unban(strings.TrimSpace(req.IP), hostID, h.userName(r))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "ban_remove", fmt.Sprintf("Unbanned %s (%d bans lifted)", req.IP, n))
	middleware.JSONResponse(w, http.StatusOK, map[string]int64{"lifted": n})
}

// ---------- CrowdSec ----------

func (h *Handler) crowdsec() (*threat.CrowdSec, error) {
	ts, gs := h.threatSettings()
	if gs == nil || strings.TrimSpace(gs.CrowdSecAPIKey) == "" {
		return nil, fmt.Errorf("CrowdSec is not set up: add the Local API URL and bouncer key in Threat Blocking → CrowdSec")
	}
	return threat.NewCrowdSec(gs.CrowdSecAPIURL, gs.CrowdSecAPIKey, ts.CrowdSecMachineID, ts.CrowdSecMachinePassword), nil
}

type csStatus struct {
	Configured bool      `json:"configured"`
	BouncerOK  bool      `json:"bouncer_ok"`
	MachineOK  bool      `json:"machine_ok"`
	CanManage  bool      `json:"can_manage"`
	Error      string    `json:"error,omitempty"`
	Decisions  int       `json:"decisions"` // active local/manual decisions (needs the machine login)
	ByScenario []kvCount `json:"by_scenario,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
}

type kvCount struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

var (
	csCacheMu sync.Mutex
	csCache   csStatus
)

func (h *Handler) crowdsecStatus(force bool) csStatus {
	csCacheMu.Lock()
	if !force && time.Since(csCache.CheckedAt) < 60*time.Second {
		c := csCache
		csCacheMu.Unlock()
		return c
	}
	csCacheMu.Unlock()
	st := csStatus{CheckedAt: time.Now()}
	c, err := h.crowdsec()
	if err == nil {
		st.Configured = true
		st.CanManage = c.CanManage()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		st.BouncerOK, st.MachineOK, err = c.Ping(ctx)
		if err != nil {
			st.Error = err.Error()
		} else if st.MachineOK {
			if list, err := c.Decisions(ctx, 1000); err == nil {
				st.Decisions = len(list)
				counts := map[string]int{}
				for _, d := range list {
					counts[d.Scenario]++
				}
				for k, v := range counts {
					st.ByScenario = append(st.ByScenario, kvCount{k, v})
				}
				st.ByScenario = sortKV(st.ByScenario)
			} else {
				st.Error = err.Error()
			}
		}
	}
	csCacheMu.Lock()
	csCache = st
	csCacheMu.Unlock()
	return st
}

func sortKV(l []kvCount) []kvCount {
	for i := 1; i < len(l); i++ {
		for j := i; j > 0 && l[j].Count > l[j-1].Count; j-- {
			l[j], l[j-1] = l[j-1], l[j]
		}
	}
	if len(l) > 6 {
		l = l[:6]
	}
	return l
}

func (h *Handler) handleCrowdSecDecisions(w http.ResponseWriter, r *http.Request) {
	c, err := h.crowdsec()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	list, err := c.Decisions(ctx, 1000)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	if list == nil {
		list = []threat.Decision{}
	}
	middleware.JSONResponse(w, http.StatusOK, list)
}

func (h *Handler) handleCrowdSecLookup(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if net.ParseIP(ip) == nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "enter a valid IP address")
		return
	}
	c, err := h.crowdsec()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	list, err := c.Lookup(ctx, ip)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	if list == nil {
		list = []threat.Decision{}
	}
	ts, _ := h.threatSettings()
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"ip": ip, "decisions": list, "whitelisted": threat.Ignored(ip, false, ts.CrowdSecIgnoreIPs),
	})
}

func (h *Handler) handleCrowdSecBan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP       string `json:"ip"`
		Duration string `json:"duration"`
		Reason   string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	c, err := h.crowdsec()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Duration == "" {
		ts, _ := h.threatSettings()
		req.Duration = ts.CrowdSecBanDuration
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := c.Ban(ctx, req.IP, req.Duration, strings.TrimSpace(req.Reason)); err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	h.crowdsecStatus(true)
	h.auditLog(r, "crowdsec_ban", fmt.Sprintf("CrowdSec ban %s for %s", req.IP, req.Duration))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "banned"})
}

func (h *Handler) handleCrowdSecUnban(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
		ID int64  `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	c, err := h.crowdsec()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	n := 1
	if req.ID > 0 {
		err = c.DeleteDecision(ctx, req.ID)
	} else {
		n, err = c.DeleteIP(ctx, strings.TrimSpace(req.IP))
	}
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	h.crowdsecStatus(true)
	h.auditLog(r, "crowdsec_unban", fmt.Sprintf("CrowdSec unban %s (decision %d, %d removed)", req.IP, req.ID, n))
	middleware.JSONResponse(w, http.StatusOK, map[string]int{"deleted": n})
}

// ---------- summary ----------

func (h *Handler) handleThreatSummary(w http.ResponseWriter, r *http.Request) {
	sum := h.threat.Summary()
	vis := h.visibleHostIDs(r)
	if !isAdminReq(r) {
		for id := range sum.BlockedByHost {
			if !vis[id] {
				delete(sum.BlockedByHost, id)
			}
		}
		for id := range sum.FailuresByHost {
			if !vis[id] {
				delete(sum.FailuresByHost, id)
			}
		}
	}
	names := map[int64]string{}
	hostsF2B, hostsCS := 0, 0
	for _, host := range h.visibleHosts(r) {
		host = h.db.HostWithRouteAccess(host)
		names[host.ID] = host.Name
		if host.Enabled && host.Fail2BanEnabled && host.Type != "l4" {
			hostsF2B++
		}
		if host.Enabled && host.CrowdSecEnabled {
			hostsCS++
		}
	}
	if sum.PluginMissing {
		hostsF2B = 0 // nothing is enforced without caddy-fail2ban
	}
	recent, _ := h.db.RecentBans(8)
	out := []models.Ban{}
	for _, b := range recent {
		if h.banVisible(r, b, vis) {
			out = append(out, b)
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"fail2ban":       sum,
		"recent_bans":    out,
		"host_names":     names,
		"hosts_fail2ban": hostsF2B,
		"hosts_crowdsec": hostsCS,
		"crowdsec":       h.crowdsecStatus(r.URL.Query().Get("refresh") == "1"),
	})
}

// ---------- GeoIP database ----------

func (h *Handler) geoipStatus() map[string]interface{} {
	p := h.generator.GeoIPDBPath()
	st := map[string]interface{}{"path": p, "exists": false}
	if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
		st["exists"], st["size"], st["modified"] = true, fi.Size(), fi.ModTime()
		st["source"], _ = geoip.SourceOf(p)
		st["edition"] = h.geo.edition()
	}
	return st
}

func (h *Handler) handleGeoIPStatus(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.geoipStatus())
}

func (h *Handler) handleGeoIPDownload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source  string `json:"source"`
		Edition string `json:"edition"` // country (default) or city
		Reload  bool   `json:"reload"`  // reload Caddy afterwards so it reads the new file
	}
	_ = decodeJSON(r, &req)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res, reloaded, reloadErr, err := h.downloadGeoIP(ctx, req.Source, req.Edition, req.Reload)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, "GeoIP download failed: "+err.Error())
		return
	}
	h.auditLog(r, "geoip_download", fmt.Sprintf("Downloaded %s GeoIP database (%d bytes) to %s", res.Source, res.Size, res.Path))
	st := h.geoipStatus()
	st["source"] = res.Source
	if reloadErr != nil {
		st["reload_error"] = reloadErr.Error()
	} else if reloaded {
		st["reloaded"] = true
	}
	middleware.JSONResponse(w, http.StatusOK, st)
}

// downloadGeoIP fetches a database, points the GeoIP filters at it when no other
// file was chosen, and with reload loads the applied configuration again so a running
// Caddy reads the new file (pending edits stay pending).
func (h *Handler) downloadGeoIP(ctx context.Context, source, edition string, reload bool) (res geoip.Result, reloaded bool, reloadErr, err error) {
	ts, gs := h.threatSettings()
	res, err = geoip.Download(ctx, source, edition, filepath.Join(h.dataDir, "geoip"), ts.MaxMindAccountID, ts.MaxMindLicenseKey)
	if err != nil {
		return res, false, nil, err
	}
	rel := filepath.ToSlash(filepath.Join("geoip", filepath.Base(res.Path)))
	if gs != nil && gs.GeoIPDBPath != rel {
		cur := strings.TrimSpace(gs.GeoIPDBPath)
		if cur == "" || !fileExists(h.generator.GeoIPDBPath()) || strings.HasPrefix(filepath.ToSlash(cur), "geoip/") {
			gs.GeoIPDBPath = rel
			_ = h.db.SaveGlobalSettings(gs)
		}
	}
	if reload && h.supervisor.Status().Running && filepath.Clean(res.Path) == filepath.Clean(h.generator.GeoIPDBPath()) {
		if reloadErr = h.reloadOrRestart(); reloadErr == nil {
			reloaded = true
		}
	}
	return res, reloaded, reloadErr, nil
}

// geoipUpdateDue reports which source the database in use should be downloaded from again
// now ("" = not due): automatic updates are on, CMDdy downloaded the file, it is older than
// the interval and the last attempt was over 6 hours ago.
func geoipUpdateDue(days int, path string, modified, lastTry, now time.Time) string {
	src, _ := geoip.SourceOf(path)
	if days <= 0 || src == "" || modified.IsZero() || now.Sub(modified) < time.Duration(days)*24*time.Hour || now.Sub(lastTry) < 6*time.Hour {
		return ""
	}
	return src
}

// runGeoIPUpdates downloads the GeoIP database again when it is older than the chosen
// interval (Threat Blocking > GeoIP > Automatic Updates) and reloads Caddy.
func (h *Handler) runGeoIPUpdates(stop <-chan struct{}) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	var lastTry time.Time
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		ts, _ := h.threatSettings()
		p := h.generator.GeoIPDBPath()
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		now := time.Now()
		src := geoipUpdateDue(ts.GeoIPUpdateDays, p, fi.ModTime(), lastTry, now)
		if src == "" {
			continue
		}
		lastTry = now
		_, edition := geoip.SourceOf(p)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		res, _, reloadErr, err := h.downloadGeoIP(ctx, src, edition, true)
		cancel()
		switch {
		case err != nil:
			log.Printf("GeoIP update: %v (keeping the current database)", err)
			_ = h.audit.LogSystem("geoip_update_failed", "Automatic GeoIP database update failed: "+err.Error())
		case reloadErr != nil:
			_ = h.audit.LogSystem("geoip_update", fmt.Sprintf("Updated the %s GeoIP database (%d bytes); Caddy did not reload: %v", res.Source, res.Size, reloadErr))
		default:
			_ = h.audit.LogSystem("geoip_update", fmt.Sprintf("Updated the %s GeoIP database (%d bytes)", res.Source, res.Size))
		}
	}
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// geoIPProblem returns an error when an enabled host filters by country but the
// database file is missing (Caddy would refuse the whole config), or by province but the
// database only knows countries (the filter would block or allow the wrong visitors).
func (h *Handler) geoIPProblem() error {
	hosts, err := h.db.ListHosts()
	if err != nil {
		return nil
	}
	gs, _ := h.db.GetGlobalSettings()
	var names, byProvince []string
	for _, host := range hosts {
		m, places := models.EffectiveGeoIP(host.GeoIPMode, host.GeoIPCountries, gs)
		uses, provinces := m != "", models.GeoHasProvinces(places)
		for _, rt := range h.db.RoutesOverriding(host.ID) {
			ra := rt.EffectiveAccess(&host)
			rm, rp := models.EffectiveGeoIP(ra.GeoIPMode, ra.GeoIPCountries, gs)
			uses, provinces = uses || rm != "", provinces || models.GeoHasProvinces(rp)
		}
		if host.Enabled && host.Type != "l4" && uses {
			names = append(names, host.Name)
			if provinces {
				byProvince = append(byProvince, host.Name)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	p := h.generator.GeoIPDBPath()
	if fileExists(p) {
		if len(byProvince) == 0 {
			return nil
		}
		if list, ready := h.geo.provinces(); h.geo.edition() == geoip.EditionCity && (!ready || len(list) > 0) {
			return nil
		}
		return fmt.Errorf("the GeoIP database in use has no provinces, but %s filters by province. Download a City database in Threat Blocking → GeoIP, or pick whole countries",
			strings.Join(byProvince, ", "))
	}
	return fmt.Errorf("the GeoIP country database was not found at %s (used by %s). Download it in Threat Blocking → GeoIP, or turn the country filter off",
		p, strings.Join(names, ", "))
}
