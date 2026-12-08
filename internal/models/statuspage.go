package models

import (
	"path/filepath"
	"regexp"
	"strings"
)

// StatusPageSettings configures the public read-only status page. CMDdy writes
// it as a static page (data/status/index.html plus status.json) every 30 seconds, so it
// can be served by Caddy on its own hostname without exposing CMDdy itself.
type StatusPageSettings struct {
	Enabled bool   `json:"enabled"`
	Title   string `json:"title"`
	Intro   string `json:"intro"`
	// HostID is the Sites & Routes host that publishes the page (type "status"). It is
	// created when the page is enabled; its hostnames, access control, threat blocking
	// and monitoring are edited like any host's. Enabling or disabling one does the same
	// to the other.
	HostID int64 `json:"host_id"`
	// Hostname is the old "Publish on hostname" field. It becomes the status host's
	// hostname once and then stays empty.
	Hostname string `json:"hostname,omitempty"`
	// DefaultInclude: hosts without their own choice are shown ("all") or left out ("none").
	DefaultInclude string `json:"default_include"`
	// HostIDs and Names are the old global host list and public names. They are moved onto
	// the hosts (Host.StatusPage) once and then stay empty.
	HostIDs     []int64           `json:"host_ids,omitempty"`
	Names       map[string]string `json:"names,omitempty"`
	ShowLatency bool              `json:"show_latency"`
	ShowUptime  bool              `json:"show_uptime"`
	// Appearance and extra content.
	Theme       string `json:"theme"`        // dark (default), light, auto (the visitor's system)
	AccentColor string `json:"accent_color"` // #rrggbb: title bar and links
	LogoURL     string `json:"logo_url"`     // image above the title (http(s) URL or /path)
	Footer      string `json:"footer"`       // text under the list
	HideUpdated bool   `json:"hide_updated"` // hide "Updated ... refreshes every minute"
	RefreshSec  int    `json:"refresh_sec"`  // how often the page reloads itself; 0 = never
	CustomCSS   string `json:"custom_css"`   // extra CSS after the built-in styles
}

// StatusAccentDefault is the default accent colour of the status page.
const StatusAccentDefault = "#3b82f6"

var hexColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// HostTypeStatus is the type of the host that serves the public status page.
const HostTypeStatus = "status"

// HostTypePortal is the type of a host that serves a caddy-security sign-in portal
// (created and kept in step by Access Control > Sign-in portals).
const HostTypePortal = "portal"

// LinkedHostType reports whether a host type is created and owned by another feature
// (status page, sign-in portal): such hosts keep their type and can't be made by hand.
func LinkedHostType(t string) bool { return t == HostTypeStatus || t == HostTypePortal }

// HostStatusPage is a host's own status page settings (host editor > Monitoring).
type HostStatusPage struct {
	// Include: "" follows the status page default, "show" always lists the host, "hide" never does.
	Include string `json:"include,omitempty"`
	// Name is the public name shown instead of the host name.
	Name string `json:"name,omitempty"`
	// Description is a short public line shown under the name.
	Description string `json:"description,omitempty"`
}

// Normalize trims the texts and drops unknown include values.
func (h *HostStatusPage) Normalize() {
	if h.Include != "show" && h.Include != "hide" {
		h.Include = ""
	}
	h.Name = clip(strings.TrimSpace(h.Name), 100)
	h.Description = clip(strings.TrimSpace(h.Description), 200)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Shown reports whether the host is listed, given the page's default.
func (h HostStatusPage) Shown(defaultInclude string) bool {
	switch h.Include {
	case "show":
		return true
	case "hide":
		return false
	}
	return defaultInclude != "none"
}

// DefaultStatusPageSettings returns the defaults.
func DefaultStatusPageSettings() StatusPageSettings {
	return StatusPageSettings{Title: "Service status", DefaultInclude: "all", ShowUptime: true, ShowLatency: false,
		Theme: "dark", AccentColor: StatusAccentDefault, RefreshSec: 60}
}

// Normalized fills in defaults.
func (s StatusPageSettings) Normalized() StatusPageSettings {
	s.Title = strings.TrimSpace(s.Title)
	if s.Title == "" {
		s.Title = "Service status"
	}
	s.Hostname = strings.ToLower(strings.TrimSpace(s.Hostname))
	if s.DefaultInclude != "none" {
		s.DefaultInclude = "all"
	}
	if s.Theme != "auto" && s.Theme != "light" {
		s.Theme = "dark"
	}
	if !hexColorRe.MatchString(s.AccentColor) {
		s.AccentColor = StatusAccentDefault
	}
	s.AccentColor = strings.ToLower(s.AccentColor)
	s.LogoURL = strings.TrimSpace(s.LogoURL)
	if s.LogoURL != "" && !strings.HasPrefix(s.LogoURL, "https://") && !strings.HasPrefix(s.LogoURL, "http://") && !strings.HasPrefix(s.LogoURL, "/") {
		s.LogoURL = ""
	}
	s.Footer = strings.TrimSpace(s.Footer)
	switch {
	case s.RefreshSec < 0:
		s.RefreshSec = 0
	case s.RefreshSec > 0 && s.RefreshSec < 15:
		s.RefreshSec = 15
	case s.RefreshSec > 3600:
		s.RefreshSec = 3600
	}
	return s
}

// StatusDir is where the status page files are written.
func StatusDir(dataDir string) string { return filepath.Join(dataDir, "status") }
