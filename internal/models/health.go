package models

import "time"

// Health check modes.
const (
	HealthOff  = "off"
	HealthTCP  = "tcp"
	HealthPing = "ping"
	HealthHTTP = "http"
)

// HealthSettings are the global defaults for backend health checks.
type HealthSettings struct {
	Mode          string `json:"mode"`            // default for hosts: off, tcp, ping, http
	IntervalSec   int    `json:"interval_sec"`    // seconds between checks
	TimeoutSec    int    `json:"timeout_sec"`     // per check
	FailThreshold int    `json:"fail_threshold"`  // consecutive failures before a backend is "down"
	HTTPPath      string `json:"http_path"`       // path used for HTTP checks when a host gives none
	ExpectStatus  string `json:"expect_status"`   // e.g. "200-399" or "200,204"
	ExpectBody    string `json:"expect_body"`     // text the response must contain ("" = any)
	DownPage      bool   `json:"down_page"`       // show the "backend down" page
	DownAfterSec  int    `json:"down_after_sec"`  // ...once down for this long
	PageTitle     string `json:"page_title"`      // heading of the page
	PageMessage   string `json:"page_message"`    // text of the page ({host} = host name)
	PageHTML      string `json:"page_html"`       // full custom HTML (overrides title/message)
	RetryAfterSec int    `json:"retry_after_sec"` // page auto-refresh
	// AutoApply: when a down page must be shown but the running config lacks its switch,
	// "" / "idle" = apply automatically if nothing else is unapplied, "always", "never".
	AutoApply string `json:"auto_apply"`
}

// DefaultHealthSettings checks every HTTP proxy backend with an HTTP request (run by
// Caddy) every 30 seconds and shows the "backend down" page after two minutes of
// downtime. Layer 4 hosts that follow the default use TCP (UDP ones are not checked).
func DefaultHealthSettings() HealthSettings {
	return HealthSettings{
		Mode: HealthHTTP, IntervalSec: 30, TimeoutSec: 5, FailThreshold: 2, HTTPPath: "/",
		ExpectStatus: "200-399", DownPage: true, DownAfterSec: 120,
		PageTitle: "Service temporarily unavailable", PageMessage: "{host} is not responding right now. This page will retry automatically.",
		RetryAfterSec: 30,
	}
}

// Normalized fills missing values with defaults.
func (s HealthSettings) Normalized() HealthSettings {
	d := DefaultHealthSettings()
	if s.Mode == "" {
		s.Mode = d.Mode
	}
	if s.IntervalSec < 5 {
		s.IntervalSec = d.IntervalSec
	}
	if s.TimeoutSec < 1 {
		s.TimeoutSec = d.TimeoutSec
	}
	if s.FailThreshold < 1 {
		s.FailThreshold = d.FailThreshold
	}
	if s.HTTPPath == "" {
		s.HTTPPath = "/"
	}
	if s.ExpectStatus == "" {
		s.ExpectStatus = d.ExpectStatus
	}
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
	return s
}

// HostHealth overrides the global health check for one host. Zero values use the global setting.
type HostHealth struct {
	Mode          string `json:"mode"`   // "" = global default, off, tcp, ping, http
	Target        string `json:"target"` // host:port, host or URL; "" = the host's upstream
	ExpectStatus  string `json:"expect_status"`
	ExpectBody    string `json:"expect_body"`
	SkipTLSVerify bool   `json:"skip_tls_verify"`
	IntervalSec   int    `json:"interval_sec"`
	TimeoutSec    int    `json:"timeout_sec"`
	DownAfterSec  int    `json:"down_after_sec"` // -1 never show the page
	DownPage      string `json:"down_page"`      // "" global, "on", "off"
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
