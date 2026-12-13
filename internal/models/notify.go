package models

import (
	"strconv"
	"strings"
	"time"
)

// Notification event kinds.
const (
	NotifyBackendDown = "backend_down"
	NotifyBackendUp   = "backend_up"
	NotifyAuthDown    = "auth_down"
	NotifyAuthUp      = "auth_up"
	NotifyCertExpiry  = "cert_expiry"
	NotifyNewBan      = "new_ban"
	NotifyCaddyCrash  = "caddy_crash"
	NotifyApplyFailed = "apply_failed"
	NotifyConfigDrift = "caddyfile_changed"
	NotifyTunnel      = "tunnel"
	NotifyErrorSpike  = "error_spike"
	NotifyMaintenance = "maintenance"
	NotifyUpdate      = "update_available"
	NotifyLocalDNS    = "local_dns"
	NotifyIPChanged   = "ip_changed"
	NotifyDDNSFailed  = "ddns_failed"
	// System conditions of the machine CMDdy runs on.
	NotifySystemCPU    = "system_cpu"
	NotifySystemMemory = "system_memory"
	NotifySystemDisk   = "system_disk"
)

// NotifyEventKinds lists every event in display order.
var NotifyEventKinds = []string{NotifyBackendDown, NotifyBackendUp, NotifyAuthDown, NotifyAuthUp,
	NotifyCertExpiry, NotifyErrorSpike, NotifyNewBan, NotifyCaddyCrash, NotifyApplyFailed, NotifyConfigDrift, NotifyTunnel, NotifyMaintenance, NotifyUpdate, NotifyLocalDNS, NotifyIPChanged, NotifyDDNSFailed,
	NotifySystemCPU, NotifySystemMemory, NotifySystemDisk}

// DefaultNotifyEvents are the events a new channel is sent.
var DefaultNotifyEvents = []string{NotifyBackendDown, NotifyBackendUp, NotifyAuthDown, NotifyAuthUp, NotifyCertExpiry,
	NotifyErrorSpike, NotifyCaddyCrash, NotifyConfigDrift, NotifyTunnel, NotifyUpdate, NotifyLocalDNS, NotifyIPChanged, NotifyDDNSFailed,
	NotifySystemCPU, NotifySystemMemory, NotifySystemDisk}

// DefaultNotifyHistoryDays is how long sent notifications are kept by default.
const DefaultNotifyHistoryDays = 30

// NotifyWhen is when a channel is sent a notification.
type NotifyWhen struct {
	// Events are the event kinds the channel receives.
	Events []string `json:"events"`
	// CertDays warns this many days before a certificate expires.
	CertDays int `json:"cert_days"`
	// RepeatSeconds suppresses repeats of the same event (same host / cert) within this time.
	RepeatSeconds int `json:"repeat_seconds"`
	// BanDigestSeconds collects new bans for this long and sends them as one message.
	BanDigestSeconds int `json:"ban_digest_seconds"`
	// SpikeErrors / SpikePercent: a host's server errors (5xx) in the last 5 minutes
	// that count as a spike: at least SpikeErrors and at least SpikePercent of its requests.
	SpikeErrors  int `json:"spike_errors"`
	SpikePercent int `json:"spike_percent"`
	// CPUPercent / MemPercent: CPU or memory use (percent) that counts as high once it
	// lasts SustainSeconds. DiskPercent: how full a filesystem may get before a warning.
	CPUPercent     int `json:"cpu_percent"`
	MemPercent     int `json:"mem_percent"`
	DiskPercent    int `json:"disk_percent"`
	SustainSeconds int `json:"sustain_seconds"`
}

// DefaultNotifyWhen returns the defaults for a new channel.
func DefaultNotifyWhen() NotifyWhen {
	return NotifyWhen{Events: append([]string(nil), DefaultNotifyEvents...), CertDays: 14, RepeatSeconds: 900,
		BanDigestSeconds: 300, SpikeErrors: 20, SpikePercent: 10, CPUPercent: 90, MemPercent: 90, DiskPercent: 90, SustainSeconds: 300}
}

// Normalized fills in defaults and drops unknown events.
func (w NotifyWhen) Normalized() NotifyWhen {
	d := DefaultNotifyWhen()
	known := map[string]bool{}
	for _, k := range NotifyEventKinds {
		known[k] = true
	}
	seen := map[string]bool{}
	ev := []string{}
	for _, k := range w.Events {
		if known[k] && !seen[k] {
			seen[k] = true
			ev = append(ev, k)
		}
	}
	w.Events = ev
	if w.CertDays <= 0 || w.CertDays > 365 {
		w.CertDays = d.CertDays
	}
	if w.RepeatSeconds < 0 {
		w.RepeatSeconds = 0
	}
	if w.BanDigestSeconds < 10 {
		w.BanDigestSeconds = d.BanDigestSeconds
	}
	if w.SpikeErrors <= 0 {
		w.SpikeErrors = d.SpikeErrors
	}
	if w.SpikePercent <= 0 || w.SpikePercent > 100 {
		w.SpikePercent = d.SpikePercent
	}
	for _, p := range []struct {
		v   *int
		def int
	}{{&w.CPUPercent, d.CPUPercent}, {&w.MemPercent, d.MemPercent}, {&w.DiskPercent, d.DiskPercent}} {
		if *p.v <= 0 || *p.v > 100 {
			*p.v = p.def
		}
	}
	if w.SustainSeconds < 60 || w.SustainSeconds > 86400 {
		w.SustainSeconds = d.SustainSeconds
	}
	return w
}

// Wants reports whether the event kind is turned on.
func (w NotifyWhen) Wants(kind string) bool {
	for _, k := range w.Events {
		if k == kind {
			return true
		}
	}
	return false
}

// NotifyChannel is one place notifications are sent to: a provider and its settings.
type NotifyChannel struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Enabled  bool   `json:"enabled"`
	// Config holds the provider's fields (see notify.Providers); stored sealed.
	Config map[string]string `json:"config"`
	Notes  string            `json:"notes"`
	// Colour is a theme colour name (accent, info, warning, danger, pending, muted).
	Colour string     `json:"colour"`
	When   NotifyWhen `json:"when"`
	// LastSent / LastError describe the newest history entry (read only).
	LastSent  *time.Time `json:"last_sent,omitempty"`
	LastError string     `json:"last_error,omitempty"`
}

// NotifyColours are the colours a channel can be tagged with.
var NotifyColours = []string{"", "accent", "info", "warning", "danger", "pending", "muted"}

// Normalized trims fields and fills in defaults.
func (c NotifyChannel) Normalized() NotifyChannel {
	c.Name = strings.TrimSpace(c.Name)
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	if c.Config == nil {
		c.Config = map[string]string{}
	}
	ok := false
	for _, k := range NotifyColours {
		ok = ok || k == c.Colour
	}
	if !ok {
		c.Colour = ""
	}
	c.When = c.When.Normalized()
	return c
}

// NotifyHistory is one delivered (or failed) notification.
type NotifyHistory struct {
	ID        int64     `json:"id"`
	ChannelID string    `json:"channel_id"`
	Channel   string    `json:"channel,omitempty"`
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Error     string    `json:"error,omitempty"`
}

// LegacyNotifySettings is the notification settings blob kept in global_settings
// before channels moved to their own tables (schema v8).
type LegacyNotifySettings struct {
	Channels         []LegacyNotifyChannel `json:"channels"`
	Events           map[string]bool       `json:"events"`
	CertDays         int                   `json:"cert_days"`
	RepeatSeconds    int                   `json:"repeat_seconds"`
	BanDigestSeconds int                   `json:"ban_digest_seconds"`
	SpikeErrors      int                   `json:"spike_errors"`
	SpikePercent     int                   `json:"spike_percent"`
}

// LegacyNotifyChannel is a channel in LegacyNotifySettings.
type LegacyNotifyChannel struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"type"` // webhook, ntfy, discord, email
	Enabled  bool     `json:"enabled"`
	URL      string   `json:"url"`
	Token    string   `json:"token"`
	SMTPHost string   `json:"smtp_host"`
	SMTPPort int      `json:"smtp_port"`
	Security string   `json:"security"`
	Username string   `json:"username"`
	Password string   `json:"password"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Events   []string `json:"events"`
}

// Channel converts a legacy channel to the provider form; events left empty took
// every event turned on globally.
func (s LegacyNotifySettings) Channel(lc LegacyNotifyChannel) NotifyChannel {
	when := NotifyWhen{CertDays: s.CertDays, RepeatSeconds: s.RepeatSeconds, BanDigestSeconds: s.BanDigestSeconds,
		SpikeErrors: s.SpikeErrors, SpikePercent: s.SpikePercent}
	if s.Events == nil {
		s.Events = map[string]bool{}
		for _, k := range DefaultNotifyEvents {
			s.Events[k] = true
		}
	}
	if len(lc.Events) > 0 {
		for _, k := range lc.Events {
			if s.Events[k] {
				when.Events = append(when.Events, k)
			}
		}
	} else {
		for _, k := range NotifyEventKinds {
			if s.Events[k] {
				when.Events = append(when.Events, k)
			}
		}
	}
	c := NotifyChannel{ID: lc.ID, Name: lc.Name, Enabled: lc.Enabled, When: when, Config: map[string]string{}}
	switch strings.ToLower(lc.Type) {
	case "webhook":
		c.Provider = "webhook"
		c.Config["url"], c.Config["authorization"] = lc.URL, lc.Token
	case "ntfy":
		c.Provider = "ntfy"
		c.Config["url"], c.Config["token"] = lc.URL, lc.Token
	case "discord":
		c.Provider = "discord_webhook"
		c.Config["url"] = lc.URL
	case "email":
		c.Provider = "email"
		port := ""
		if lc.SMTPPort > 0 {
			port = strconv.Itoa(lc.SMTPPort)
		}
		c.Config = map[string]string{"host": lc.SMTPHost, "port": port, "security": lc.Security, "username": lc.Username,
			"password": lc.Password, "from": lc.From, "to": lc.To}
	default:
		c.Provider = strings.ToLower(lc.Type)
	}
	if c.Name == "" {
		c.Name = c.Provider
	}
	return c.Normalized()
}
