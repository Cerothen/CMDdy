package models

import (
	"strings"
	"time"
)

// Health check modes. "" on a host means "inherit the global default" and on a route
// "inherit the parent host's check" (no check of its own).
const (
	HealthOff  = "off"
	HealthTCP  = "tcp"
	HealthPing = "ping"
	// HealthHTTP is an active HTTP check run by Caddy (reverse_proxy health_uri).
	HealthHTTP = "http"
	// HealthHTTPPassive marks upstreams down from live traffic (fail_duration, max_fails,
	// unhealthy_status on reverse_proxy).
	HealthHTTPPassive = "http_passive"
	// HealthL4Passive is caddy-l4's passive check on the layer4 proxy handler.
	HealthL4Passive = "l4_passive"
)

// Host kinds for health checks: which check types a host or route may use.
const (
	HealthKindHTTP  = "http"   // HTTP hosts (reverse proxy, static, ...)
	HealthKindL4TCP = "l4_tcp" // layer 4 hosts on TCP
	HealthKindL4UDP = "l4_udp" // layer 4 hosts on UDP
	HealthKindRoute = "route"  // nested routes under HTTP hosts
)

// HealthModesFor lists the check types allowed for a kind ("" = inherit).
func HealthModesFor(kind string) []string {
	switch kind {
	case HealthKindL4TCP:
		return []string{"", HealthL4Passive, HealthTCP, HealthPing, HealthOff}
	case HealthKindL4UDP:
		return []string{"", HealthOff, HealthL4Passive}
	case HealthKindRoute:
		return []string{"", HealthHTTP, HealthHTTPPassive, HealthTCP, HealthPing, HealthOff}
	case "global":
		return []string{HealthTCP, HealthHTTPPassive, HealthPing, HealthOff}
	}
	return []string{"", HealthHTTP, HealthHTTPPassive, HealthTCP, HealthPing, HealthOff}
}

// HealthModeAllowed reports whether mode is allowed for kind.
func HealthModeAllowed(kind, mode string) bool {
	for _, m := range HealthModesFor(kind) {
		if m == mode {
			return true
		}
	}
	return false
}

// HealthKind is the health check kind of a host.
func HealthKind(h *Host) string {
	if h.Type != "l4" {
		return HealthKindHTTP
	}
	if strings.EqualFold(strings.TrimSpace(h.L4Protocol), "udp") {
		return HealthKindL4UDP
	}
	return HealthKindL4TCP
}

// Down-page reload modes (HealthSettings.AutoApply).
const (
	AutoApplyTemp     = "temp_caddyfile" // add the page switch to the running Caddyfile only
	AutoApplyClean    = "clean_only"     // full apply, only when nothing else is unapplied
	AutoApplyAll      = "apply_all"      // full apply, including other unapplied changes
	AutoApplyDisabled = "disabled"       // never reload for a down page
)

// HealthProbe holds the defaults of a check CMDdy runs (TCP connect, ping).
type HealthProbe struct {
	IntervalSec   int `json:"interval_sec"`
	TimeoutSec    int `json:"timeout_sec"`
	FailThreshold int `json:"fail_threshold"` // consecutive failures before "down"
}

// HealthHTTPActive holds the defaults of Caddy's active HTTP check. The path
// (health_uri) is set per host.
type HealthHTTPActive struct {
	IntervalSec  int    `json:"interval_sec"`  // health_interval
	TimeoutSec   int    `json:"timeout_sec"`   // health_timeout
	ExpectStatus string `json:"expect_status"` // health_status, e.g. "2xx", "200" or "200-399"
}

// HealthPassive holds the defaults of Caddy's passive checks (HTTP and layer 4).
type HealthPassive struct {
	FailDuration    string `json:"fail_duration"`    // how long a failure counts, e.g. "30s"
	MaxFails        int    `json:"max_fails"`        // failures within fail_duration before "down"
	UnhealthyStatus string `json:"unhealthy_status"` // HTTP only: response codes that count as failures, e.g. "5xx"
}

// HealthSettings are the global defaults for backend health checks.
type HealthSettings struct {
	Mode string `json:"mode"` // default for hosts: tcp, http_passive, ping, off
	// Per-type defaults.
	HTTPActive  HealthHTTPActive `json:"http_active"`
	HTTPPassive HealthPassive    `json:"http_passive"`
	TCP         HealthProbe      `json:"tcp"`
	Ping        HealthProbe      `json:"ping"`
	// Legacy single set of defaults (before per-type defaults); read to seed them.
	IntervalSec   int    `json:"interval_sec,omitempty"`
	TimeoutSec    int    `json:"timeout_sec,omitempty"`
	FailThreshold int    `json:"fail_threshold,omitempty"`
	HTTPPath      string `json:"http_path,omitempty"` // legacy; health_uri is now set per host
	ExpectStatus  string `json:"expect_status,omitempty"`
	ExpectBody    string `json:"expect_body,omitempty"`
	DownPage      bool   `json:"down_page"`       // show the "backend down" page
	DownAfterSec  int    `json:"down_after_sec"`  // ...once down for this long
	PageTitle     string `json:"page_title"`      // heading of the page
	PageMessage   string `json:"page_message"`    // text of the page ({host} = host name)
	PageHTML      string `json:"page_html"`       // full custom HTML (overrides title/message)
	RetryAfterSec int    `json:"retry_after_sec"` // page auto-refresh
	// AutoApply: what to do when a down page must be shown but the running config lacks
	// its switch: temp_caddyfile (default), clean_only, apply_all or disabled.
	AutoApply string `json:"auto_apply"`
}

// DefaultHealthSettings checks every backend with a TCP connect every 30 seconds
// (layer 4 UDP hosts are not checked) and shows the "backend down" page after two
// minutes of downtime.
func DefaultHealthSettings() HealthSettings {
	return HealthSettings{
		Mode:        HealthTCP,
		HTTPActive:  HealthHTTPActive{IntervalSec: 30, TimeoutSec: 5, ExpectStatus: "2xx"},
		HTTPPassive: HealthPassive{FailDuration: "30s", MaxFails: 1, UnhealthyStatus: "5xx"},
		TCP:         HealthProbe{IntervalSec: 30, TimeoutSec: 5, FailThreshold: 2},
		Ping:        HealthProbe{IntervalSec: 30, TimeoutSec: 5, FailThreshold: 2},
		DownPage:    true, DownAfterSec: 120,
		PageTitle: "Service temporarily unavailable", PageMessage: "{host} is not responding right now. This page will retry automatically.",
		RetryAfterSec: 30, AutoApply: AutoApplyTemp,
	}
}

// NormalizeAutoApply maps old and unknown reload modes to the current ones.
func NormalizeAutoApply(v string) string {
	switch v {
	case AutoApplyTemp, AutoApplyClean, AutoApplyAll, AutoApplyDisabled:
		return v
	case "idle":
		return AutoApplyClean
	case "always":
		return AutoApplyAll
	case "never":
		return AutoApplyDisabled
	}
	return AutoApplyTemp
}

func normProbe(p HealthProbe, legacy HealthSettings, d HealthProbe) HealthProbe {
	if p.IntervalSec == 0 && legacy.IntervalSec >= 5 {
		p.IntervalSec = legacy.IntervalSec
	}
	if p.TimeoutSec == 0 && legacy.TimeoutSec >= 1 {
		p.TimeoutSec = legacy.TimeoutSec
	}
	if p.FailThreshold == 0 && legacy.FailThreshold >= 1 {
		p.FailThreshold = legacy.FailThreshold
	}
	if p.IntervalSec < 5 {
		p.IntervalSec = d.IntervalSec
	}
	if p.TimeoutSec < 1 {
		p.TimeoutSec = d.TimeoutSec
	}
	if p.FailThreshold < 1 {
		p.FailThreshold = d.FailThreshold
	}
	return p
}

// Normalized fills missing values with defaults and maps old values (a global HTTP
// check, the single set of defaults, old reload modes) to the current ones.
func (s HealthSettings) Normalized() HealthSettings {
	d := DefaultHealthSettings()
	if !HealthModeAllowed("global", s.Mode) {
		s.Mode = d.Mode // includes the old global "http" (its path is per host now)
	}
	s.TCP = normProbe(s.TCP, s, d.TCP)
	s.Ping = normProbe(s.Ping, s, d.Ping)
	a := s.HTTPActive
	if a.IntervalSec == 0 && s.IntervalSec >= 5 {
		a.IntervalSec = s.IntervalSec
	}
	if a.TimeoutSec == 0 && s.TimeoutSec >= 1 {
		a.TimeoutSec = s.TimeoutSec
	}
	if strings.TrimSpace(a.ExpectStatus) == "" {
		a.ExpectStatus = strings.TrimSpace(s.ExpectStatus)
	}
	if a.IntervalSec < 5 {
		a.IntervalSec = d.HTTPActive.IntervalSec
	}
	if a.TimeoutSec < 1 {
		a.TimeoutSec = d.HTTPActive.TimeoutSec
	}
	if a.ExpectStatus == "" {
		a.ExpectStatus = d.HTTPActive.ExpectStatus
	}
	s.HTTPActive = a
	p := s.HTTPPassive
	if strings.TrimSpace(p.FailDuration) == "" {
		p.FailDuration = d.HTTPPassive.FailDuration
	}
	if p.MaxFails < 1 {
		p.MaxFails = d.HTTPPassive.MaxFails
	}
	if strings.TrimSpace(p.UnhealthyStatus) == "" {
		p.UnhealthyStatus = d.HTTPPassive.UnhealthyStatus
	}
	s.HTTPPassive = p
	// The legacy fields are only read once to seed the per-type defaults.
	s.IntervalSec, s.TimeoutSec, s.FailThreshold, s.HTTPPath, s.ExpectStatus = 0, 0, 0, "", ""
	if s.DownAfterSec < 0 {
		s.DownAfterSec = 0
	}
	if s.PageTitle == "" {
		s.PageTitle = d.PageTitle
	}
	if s.PageMessage == "" {
		s.PageMessage = d.PageMessage
	}
	if s.RetryAfterSec < 0 {
		s.RetryAfterSec = 0
	}
	s.AutoApply = NormalizeAutoApply(s.AutoApply)
	return s
}

// HostHealth overrides the global health check for one host. Zero values use the global setting.
type HostHealth struct {
	// Mode: "" inherits (global default for hosts, the parent's check for routes), or
	// off, tcp, ping, http (active, run by Caddy), http_passive, l4_passive.
	Mode string `json:"mode"`
	// Target: health_uri for HTTP Active (a path, or a URL on another address; required),
	// host:port or host for TCP and ping ("" = the host's upstream).
	Target        string `json:"target"`
	ExpectStatus  string `json:"expect_status"`
	ExpectBody    string `json:"expect_body"`
	SkipTLSVerify bool   `json:"skip_tls_verify"`
	IntervalSec   int    `json:"interval_sec"`
	TimeoutSec    int    `json:"timeout_sec"`
	DownAfterSec  int    `json:"down_after_sec"` // -1 never show the page
	DownPage      string `json:"down_page"`      // "" global, "on", "off"
	// Passive checks ("" / 0 = global default).
	FailDuration    string `json:"fail_duration,omitempty"`
	MaxFails        int    `json:"max_fails,omitempty"`
	UnhealthyStatus string `json:"unhealthy_status,omitempty"` // HTTP Passive only
}

// HealthStatus is the live state of a host's backend.
type HealthStatus struct {
	HostID      int64      `json:"host_id"`
	Mode        string     `json:"mode"`
	Target      string     `json:"target"`
	State       string     `json:"state"` // unknown, up, down, off
	Since       *time.Time `json:"since,omitempty"`
	LastCheck   *time.Time `json:"last_check,omitempty"`
	LastMs      float64    `json:"last_ms"`
	LastError   string     `json:"last_error,omitempty"`
	Failures    int        `json:"failures"`
	PageShown   bool       `json:"page_shown"`
	PageApplied bool       `json:"page_applied"` // the running Caddyfile includes the page switch
	IntervalSec int        `json:"interval_sec"`
	// CheckedBy: "caddy" (HTTP checks Caddy runs) or "cmddy" (TCP and ping).
	CheckedBy string `json:"checked_by,omitempty"`
	// Overall rolls up the host's own check, its routes and its sign-in server:
	// up, partial (a route's backend or sign-in server is down), auth_down (the host's
	// sign-in server is down), down (the host's backend is down), unknown or off.
	Overall string `json:"overall,omitempty"`
	// Routes are the host's checked routes (covered ones are left out).
	Routes []RouteHealth `json:"routes,omitempty"`
	// AuthID, AuthName and AuthState describe the host's forward-auth server, if any.
	AuthID    int64  `json:"auth_id,omitempty"`
	AuthName  string `json:"auth_name,omitempty"`
	AuthState string `json:"auth_state,omitempty"`
}

// RouteHealth is the state of one route's backend (or its own sign-in server).
type RouteHealth struct {
	RouteID   int64      `json:"route_id"`
	Path      string     `json:"path"`
	State     string     `json:"state"` // up, down, auth_down, unknown
	Target    string     `json:"target,omitempty"`
	LastError string     `json:"last_error,omitempty"`
	Since     *time.Time `json:"since,omitempty"`
}

// Overall host states.
const (
	OverallUp       = "up"
	OverallPartial  = "partial"
	OverallAuthDown = "auth_down"
	OverallDown     = "down"
)

// HealthEvent is a recorded up/down transition.
type HealthEvent struct {
	ID     int64     `json:"id"`
	HostID int64     `json:"host_id"`
	Time   time.Time `json:"time"`
	State  string    `json:"state"`
	Detail string    `json:"detail"`
}

// StatsSettings controls how long each level of detail of the traffic history is kept.
type StatsSettings struct {
	KeepMinutesHours int  `json:"keep_minutes_hours"` // minute detail kept this many hours, then rolled into hours
	KeepHoursDays    int  `json:"keep_hours_days"`    // hour detail kept this many days, then rolled into days
	KeepDaysDays     int  `json:"keep_days_days"`     // day detail kept this many days, then rolled into weeks
	KeepWeeksDays    int  `json:"keep_weeks_days"`    // weeks older than this are deleted (0 = keep forever)
	AutoCondense     bool `json:"auto_condense"`      // condense automatically every hour
}

// DefaultStatsSettings matches the chart ranges (1 hour of minutes, 1 day of hours,
// 3 months of days, 2 years of weeks) with some margin.
func DefaultStatsSettings() StatsSettings {
	return StatsSettings{KeepMinutesHours: 3, KeepHoursDays: 3, KeepDaysDays: 100, KeepWeeksDays: 800, AutoCondense: true}
}

// Normalized keeps the retention values inside sensible bounds.
func (s StatsSettings) Normalized() StatsSettings {
	clamp := func(v, lo, hi int) int {
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	s.KeepMinutesHours = clamp(s.KeepMinutesHours, 1, 24*14)
	s.KeepHoursDays = clamp(s.KeepHoursDays, 1, 365)
	s.KeepDaysDays = clamp(s.KeepDaysDays, s.KeepHoursDays, 3650)
	if s.KeepWeeksDays != 0 {
		s.KeepWeeksDays = clamp(s.KeepWeeksDays, s.KeepDaysDays, 36500)
	}
	return s
}
