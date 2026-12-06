package handlers

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/hoststats"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// ---------- per-host statistics ----------

func (h *Handler) handleHostStats(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostForView(w, r, id)
	if !ok {
		return
	}
	rng := r.URL.Query().Get("range")
	if _, ok := hoststats.Ranges[rng]; !ok {
		rng = "day"
	}
	buckets, total, err := h.history.History(id, rng)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	from := time.Now()
	if len(buckets) > 0 {
		from = buckets[0].T
	}
	events, _ := h.health.EventsSince(id, from)
	recent, paths := h.history.Errors(id)
	hst := h.health.Status(id)
	h.withApplied(&hst)
	// Uptime over the outage events of the range (more precise than check counts for long ranges).
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"host_id":   id,
		"host_name": host.Name,
		"range":     rng,
		"res":       hoststats.Ranges[rng].Res,
		"buckets":   buckets,
		"total":     total,
		"health":    hst,
		"events":    events,
		"errors":    recent,
		"err_paths": paths,
		"can_edit":  h.canEditHost(r, host),
		"ws_open":   h.openWebSockets(host),
		"ws_conns":  h.history.WebSockets(id),
	})
}

// openWebSockets is the number of open WebSocket connections to the host's upstreams,
// or nil when the running Caddy doesn't publish it (caddy_reverse_proxy_streams_active).
func (h *Handler) openWebSockets(host *models.Host) *float64 {
	m, err := h.metrics.Fetch()
	if err != nil || m == nil || m.StreamsActive == nil {
		return nil
	}
	n := 0.0
	for _, d := range health.Dials(host) {
		n += m.StreamsActive[d] + m.StreamsActive["tcp/"+d]
	}
	return &n
}

func (h *Handler) handleClearHostStats(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostForEdit(w, r, id)
	if !ok {
		return
	}
	_ = h.history.Flush()
	if err := h.db.DeleteHostStats(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.history.ClearErrors(id)
	h.auditLog(r, "stats_clear", fmt.Sprintf("Cleared the statistics history of %s", host.Name))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "cleared"})
}

// ---------- history retention ----------

func (h *Handler) statsSettingsResponse() map[string]interface{} {
	return map[string]interface{}{"settings": h.db.GetStatsSettings(), "info": h.db.GetStatsInfo()}
}

func (h *Handler) handleGetStatsSettings(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.statsSettingsResponse())
}

func (h *Handler) handleSaveStatsSettings(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetStatsSettings()
	if err := decodeJSON(r, &s); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	s = s.Normalized()
	if err := h.db.SaveStatsSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "stats_settings", fmt.Sprintf("History retention: minutes %dh, hours %dd, days %dd, weeks %dd, auto=%v",
		s.KeepMinutesHours, s.KeepHoursDays, s.KeepDaysDays, s.KeepWeeksDays, s.AutoCondense))
	middleware.JSONResponse(w, http.StatusOK, h.statsSettingsResponse())
}

func (h *Handler) handleCondenseStats(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Vacuum bool `json:"vacuum"`
	}
	_ = decodeJSON(r, &req)
	_ = h.history.Flush()
	res, err := h.history.Condense(h.db.GetStatsSettings())
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Vacuum {
		_ = h.db.Vacuum()
	}
	h.auditLog(r, "stats_condense", fmt.Sprintf("Condensed history: %d minute rows, %d hour rows, %d day rows rolled up; %d old rows deleted",
		res.MinutesToHours, res.HoursToDays, res.DaysToWeeks, res.WeeksDeleted))
	out := h.statsSettingsResponse()
	out["result"] = res
	middleware.JSONResponse(w, http.StatusOK, out)
}

// ---------- health checks ----------

// withApplied marks whether the applied Caddyfile can serve each host's down page.
func (h *Handler) withApplied(list ...*models.HealthStatus) {
	data, _ := os.ReadFile(h.generator.CaddyfilePath())
	for _, st := range list {
		st.PageApplied = strings.Contains(string(data), health.PageFile(st.HostID)) || strings.Contains(string(data), health.CaddyPageFile(st.HostID))
	}
}

func (h *Handler) handleClearHostErrors(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostForEdit(w, r, id)
	if !ok {
		return
	}
	h.history.ClearErrors(id)
	h.auditLog(r, "stats_errors_clear", fmt.Sprintf("Cleared the error list of %s", host.Name))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "cleared"})
}

func (h *Handler) handleHealthList(w http.ResponseWriter, r *http.Request) {
	all := h.health.All()
	out := map[int64]models.HealthStatus{}
	for _, host := range h.visibleHosts(r) {
		if st, ok := all[host.ID]; ok {
			h.withApplied(&st)
			out[host.ID] = st
		}
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

func (h *Handler) handleHealthCheckNow(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, ok := h.loadHostForView(w, r, id); !ok {
		return
	}
	st, err := h.health.CheckNow(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.withApplied(&st)
	middleware.JSONResponse(w, http.StatusOK, st)
}

func (h *Handler) handleGetHealthSettings(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.db.GetHealthSettings())
}

func validHealthMode(m string, allowEmpty bool) bool {
	switch m {
	case models.HealthOff, models.HealthTCP, models.HealthPing, models.HealthHTTP, models.HealthHTTPPassive, models.HealthL4Passive:
		return true
	case "":
		return allowEmpty
	}
	return false
}

// healthKindName names a health check kind in error messages.
func healthKindName(kind string) string {
	switch kind {
	case models.HealthKindL4TCP:
		return "layer 4 TCP hosts"
	case models.HealthKindL4UDP:
		return "layer 4 UDP hosts"
	case models.HealthKindRoute:
		return "routes"
	}
	return "HTTP hosts"
}

func (h *Handler) handleSaveHealthSettings(w http.ResponseWriter, r *http.Request) {
	prev := h.db.GetHealthSettings()
	s := prev
	if err := decodeJSON(r, &s); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validateHealthSettings(&s); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	s = s.Normalized()
	if err := h.db.SaveHealthSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The page switch is part of the Caddyfile only when enabled; mark hosts pending when that changes.
	if prev.DownPage != s.DownPage || prev.Mode != s.Mode {
		_ = h.db.SetPendingReload(true)
		h.markHostsPending()
	}
	h.health.Invalidate()
	h.auditLog(r, "health_settings", fmt.Sprintf("Health checks: default %s, down page=%v after %ds, reload %s", s.Mode, s.DownPage, s.DownAfterSec, s.AutoApply))
	middleware.JSONResponse(w, http.StatusOK, s)
}

func (h *Handler) markHostsPending() {
	hosts, err := h.db.ListHosts()
	if err != nil {
		return
	}
	for _, host := range hosts {
		if host.Type != "l4" && !host.Pending && host.Enabled {
			_ = h.db.MarkHostPending(host.ID)
		}
	}
}

func (h *Handler) handleHealthPreview(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetHealthSettings()
	name := r.URL.Query().Get("host")
	if name == "" {
		name = "example.com"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	_, _ = w.Write([]byte(health.RenderPage(s, name, time.Now().Add(-5*time.Minute))))
}

// validateHealthSettings checks the global health check defaults.
func validateHealthSettings(s *models.HealthSettings) error {
	if !models.HealthModeAllowed("global", s.Mode) {
		return fmt.Errorf("the default check must be TCP connect, HTTP passive, ping or off (HTTP active needs a path per host)")
	}
	probe := func(name string, iv, to, fails int) error {
		if iv < 5 || iv > 86400 {
			return fmt.Errorf("%s: the check interval must be between 5 seconds and 1 day", name)
		}
		if to < 1 || to >= iv {
			return fmt.Errorf("%s: the timeout must be at least 1 second and shorter than the interval", name)
		}
		if fails < 1 || fails > 20 {
			return fmt.Errorf("%s: failures before down must be between 1 and 20", name)
		}
		return nil
	}
	d := models.DefaultHealthSettings()
	if s.HTTPActive.IntervalSec == 0 {
		s.HTTPActive = d.HTTPActive
	}
	if s.TCP.IntervalSec == 0 {
		s.TCP = d.TCP
	}
	if s.Ping.IntervalSec == 0 {
		s.Ping = d.Ping
	}
	if s.HTTPPassive.FailDuration == "" && s.HTTPPassive.MaxFails == 0 {
		s.HTTPPassive = d.HTTPPassive
	}
	if err := probe("HTTP active", s.HTTPActive.IntervalSec, s.HTTPActive.TimeoutSec, 1); err != nil {
		return err
	}
	if err := probe("TCP connect", s.TCP.IntervalSec, s.TCP.TimeoutSec, s.TCP.FailThreshold); err != nil {
		return err
	}
	if err := probe("Ping", s.Ping.IntervalSec, s.Ping.TimeoutSec, s.Ping.FailThreshold); err != nil {
		return err
	}
	if !health.ValidStatusSpec(s.HTTPActive.ExpectStatus) {
		return fmt.Errorf("HTTP active: expected status must look like 200, 200-399 or 2xx")
	}
	if err := validatePassive(s.HTTPPassive.FailDuration, s.HTTPPassive.MaxFails, s.HTTPPassive.UnhealthyStatus); err != nil {
		return fmt.Errorf("HTTP passive: %w", err)
	}
	if s.DownAfterSec < 0 || s.DownAfterSec > 86400 {
		return fmt.Errorf("the down page delay must be between 0 and 86400 seconds")
	}
	switch s.AutoApply {
	case "", models.AutoApplyTemp, models.AutoApplyClean, models.AutoApplyAll, models.AutoApplyDisabled:
	default:
		return fmt.Errorf("invalid reload mode %q", s.AutoApply)
	}
	return nil
}

// validatePassive checks passive health check options.
func validatePassive(failDur string, maxFails int, unhealthy string) error {
	if d := strings.TrimSpace(failDur); d != "" {
		if v, err := time.ParseDuration(d); err != nil || v <= 0 {
			return fmt.Errorf("fail duration must be a duration such as 30s")
		}
	}
	if maxFails < 0 || maxFails > 100 {
		return fmt.Errorf("max fails must be between 1 and 100")
	}
	for _, f := range strings.Fields(strings.ReplaceAll(unhealthy, ",", " ")) {
		if !health.ValidStatusSpec(f) || strings.Contains(f, "-") {
			return fmt.Errorf("unhealthy status must be codes or classes such as 500 502 5xx")
		}
	}
	return nil
}

// validateHostHealth checks a host's (or, with kind route, a route's) health override.
func validateHostHealth(hh *models.HostHealth, kind string) error {
	hh.Mode = strings.TrimSpace(hh.Mode)
	hh.Target = strings.TrimSpace(hh.Target)
	if !validHealthMode(hh.Mode, true) {
		return fmt.Errorf("invalid health check type %q", hh.Mode)
	}
	if !models.HealthModeAllowed(kind, hh.Mode) {
		return fmt.Errorf("the %q health check is not available for %s", hh.Mode, healthKindName(kind))
	}
	if hh.Mode == models.HealthHTTP && hh.Target == "" {
		return fmt.Errorf("HTTP active health checks need a path (health_uri), e.g. /health")
	}
	if err := validatePassive(hh.FailDuration, hh.MaxFails, hh.UnhealthyStatus); err != nil {
		return err
	}
	if hh.IntervalSec != 0 && (hh.IntervalSec < 5 || hh.IntervalSec > 86400) {
		return fmt.Errorf("the health check interval must be between 5 seconds and 1 day")
	}
	if hh.TimeoutSec < 0 || hh.TimeoutSec > 600 {
		return fmt.Errorf("the health check timeout must be between 1 and 600 seconds")
	}
	if !health.ValidStatusSpec(hh.ExpectStatus) {
		return fmt.Errorf("expected status must look like 200, 200-399 or 2xx")
	}
	switch hh.DownPage {
	case "", "on", "off":
	default:
		return fmt.Errorf("invalid down page option")
	}
	if hh.DownAfterSec > 86400 {
		return fmt.Errorf("the down page delay must be at most one day")
	}
	if hh.Mode == models.HealthHTTP && hh.Target != "" && !strings.HasPrefix(hh.Target, "http://") && !strings.HasPrefix(hh.Target, "https://") && !strings.HasPrefix(hh.Target, "/") {
		return fmt.Errorf("the HTTP check target must be a URL (https://…) or a path (/health)")
	}
	return nil
}

type healthSummaryRow struct {
	ID          int64               `json:"id"`
	Name        string              `json:"name"`
	Kind        string              `json:"kind"` // host or auth
	Enabled     bool                `json:"enabled"`
	Hostnames   string              `json:"hostnames,omitempty"` // hosts only: to link to the site
	TLSMode     string              `json:"tls_mode,omitempty"`
	Type        string              `json:"type,omitempty"`
	Status      models.HealthStatus `json:"status"`
	Outages     int                 `json:"outages"`      // went down in the window
	DownSeconds int64               `json:"down_seconds"` // time spent down in the window
	LastOutage  *time.Time          `json:"last_outage,omitempty"`
}

// downtime sums the time spent down within [from, to] from events (newest first).
func downtime(events []models.HealthEvent, from, to time.Time, downNow bool, downSince *time.Time) (int, int64, *time.Time) {
	outages := 0
	var total time.Duration
	var last *time.Time
	// walk oldest -> newest
	var downAt *time.Time
	first := true
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		t := ev.Time
		if ev.State == "down" {
			outages++
			tt := t
			if last == nil || tt.After(*last) {
				last = &tt
			}
			if downAt == nil {
				downAt = &tt
			}
		} else if ev.State == "up" {
			if downAt != nil {
				total += t.Sub(*downAt)
				downAt = nil
			} else if first {
				total += t.Sub(from) // it was already down when the window started
			}
		}
		first = false
	}
	if downAt != nil {
		total += to.Sub(*downAt)
	} else if len(events) == 0 && downNow && downSince != nil {
		s := *downSince
		if s.Before(from) {
			s = from
		}
		total += to.Sub(s)
	}
	return outages, int64(total.Seconds()), last
}

// handleHealthSummary lists every checked backend (and sign-in service) with its state and
// its outages over the last ?hours= (default 24).
func (h *Handler) handleHealthSummary(w http.ResponseWriter, r *http.Request) {
	hours := 24
	if v, err := strconv.Atoi(r.URL.Query().Get("hours")); err == nil && v > 0 && v <= 24*90 {
		hours = v
	}
	now := time.Now()
	from := now.Add(-time.Duration(hours) * time.Hour)
	all := h.health.All()
	rows := []healthSummaryRow{}
	for _, host := range h.visibleHosts(r) {
		st, ok := all[host.ID]
		if !ok || st.Overall == "off" {
			continue
		}
		h.withApplied(&st)
		evs, _ := h.db.HealthEvents(host.ID, from, 1000)
		o, d, last := downtime(evs, from, now, st.State == "down", st.Since)
		rows = append(rows, healthSummaryRow{ID: host.ID, Name: host.Name, Kind: "host", Enabled: host.Enabled, Hostnames: host.Hostnames, TLSMode: host.TLSMode, Type: host.Type, Status: st, Outages: o, DownSeconds: d, LastOutage: last})
	}
	if fas, err := h.db.ListForwardAuths(); err == nil {
		prov := h.health.Providers()
		applied, _ := os.ReadFile(h.generator.CaddyfilePath())
		for _, fa := range fas {
			st, ok := prov[fa.ID]
			if !ok || st.State == "off" {
				continue
			}
			st.PageApplied = strings.Contains(string(applied), health.AuthCaddyPageFile(fa.ID))
			evs, _ := h.db.HealthEvents(-fa.ID, from, 1000)
			o, d, last := downtime(evs, from, now, st.State == "down", st.Since)
			rows = append(rows, healthSummaryRow{ID: fa.ID, Name: fa.Name, Kind: "auth", Enabled: true, Status: st, Outages: o, DownSeconds: d, LastOutage: last})
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"hours": hours, "rows": rows})
}
