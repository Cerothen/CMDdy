package models

import "strings"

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
)

// NotifyEventKinds lists every event in display order.
var NotifyEventKinds = []string{NotifyBackendDown, NotifyBackendUp, NotifyAuthDown, NotifyAuthUp,
	NotifyCertExpiry, NotifyErrorSpike, NotifyNewBan, NotifyCaddyCrash, NotifyApplyFailed, NotifyConfigDrift, NotifyTunnel, NotifyMaintenance, NotifyUpdate}

// NotifyChannel is one place notifications are sent to.
type NotifyChannel struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"` // webhook, ntfy, discord, email
	Enabled bool   `json:"enabled"`
	// webhook / discord / ntfy: the URL (ntfy: server + topic, e.g. https://ntfy.sh/my-topic)
	URL string `json:"url"`
	// webhook: optional Authorization header value; ntfy: access token
	Token string `json:"token"`
	// email
	SMTPHost string `json:"smtp_host"`
	SMTPPort int    `json:"smtp_port"`
	Security string `json:"security"` // starttls, tls, none
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	To       string `json:"to"` // comma separated
	// Events limits the channel to these kinds; empty = all enabled events.
	Events []string `json:"events"`
}

// NotifySettings configures notifications.
type NotifySettings struct {
	Channels []NotifyChannel `json:"channels"`
	Events   map[string]bool `json:"events"`
	// CertDays warns this many days before a certificate expires.
	CertDays int `json:"cert_days"`
	// RepeatSeconds suppresses repeats of the same event (same host / cert) within this time.
	RepeatSeconds int `json:"repeat_seconds"`
	// BanDigest sends at most one "new bans" message per this many seconds, summarising them.
	BanDigestSeconds int `json:"ban_digest_seconds"`
	// SpikeErrors / SpikePercent: a host's server errors (5xx) in the last 5 minutes
	// that count as a spike: at least SpikeErrors and at least SpikePercent of its requests.
	SpikeErrors  int `json:"spike_errors"`
	SpikePercent int `json:"spike_percent"`
}

// DefaultNotifySettings returns the defaults: no channels, the important events on.
func DefaultNotifySettings() NotifySettings {
	return NotifySettings{
		Channels: []NotifyChannel{},
		Events: map[string]bool{NotifyBackendDown: true, NotifyBackendUp: true, NotifyAuthDown: true, NotifyAuthUp: true,
			NotifyCertExpiry: true, NotifyNewBan: false, NotifyCaddyCrash: true, NotifyApplyFailed: false, NotifyConfigDrift: true, NotifyTunnel: true, NotifyErrorSpike: true, NotifyMaintenance: false, NotifyUpdate: true},
		SpikeErrors:      20,
		SpikePercent:     10,
		CertDays:         14,
		RepeatSeconds:    900,
		BanDigestSeconds: 300,
	}
}

// Normalized fills in defaults.
func (s NotifySettings) Normalized() NotifySettings {
	d := DefaultNotifySettings()
	if s.Channels == nil {
		s.Channels = []NotifyChannel{}
	}
	if s.Events == nil {
		s.Events = d.Events
	}
	for _, k := range NotifyEventKinds {
		if _, ok := s.Events[k]; !ok {
			s.Events[k] = d.Events[k]
		}
	}
	if s.CertDays <= 0 {
		s.CertDays = d.CertDays
	}
	if s.RepeatSeconds < 0 {
		s.RepeatSeconds = 0
	}
	if s.SpikeErrors <= 0 {
		s.SpikeErrors = d.SpikeErrors
	}
	if s.SpikePercent <= 0 || s.SpikePercent > 100 {
		s.SpikePercent = d.SpikePercent
	}
	if s.BanDigestSeconds <= 0 {
		s.BanDigestSeconds = d.BanDigestSeconds
	}
	for i := range s.Channels {
		c := &s.Channels[i]
		c.Type = strings.ToLower(strings.TrimSpace(c.Type))
		c.URL = strings.TrimSpace(c.URL)
		if c.Type == "email" {
			if c.Security == "" {
				c.Security = "starttls"
			}
			if c.SMTPPort == 0 {
				switch c.Security {
				case "tls":
					c.SMTPPort = 465
				case "none":
					c.SMTPPort = 25
				default:
					c.SMTPPort = 587
				}
			}
		}
		if c.Events == nil {
			c.Events = []string{}
		}
	}
	return s
}
