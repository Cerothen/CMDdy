package models

import (
	"path/filepath"
	"strings"
)

// StatusPageSettings configures the public read-only status page. CMDdy writes
// it as a static page (data/status/index.html plus status.json) every 30 seconds, so it
// can be served by Caddy on its own hostname without exposing CMDdy itself.
type StatusPageSettings struct {
	Enabled bool   `json:"enabled"`
	Title   string `json:"title"`
	Intro   string `json:"intro"`
	// Hostname: Caddy serves the page there (empty = only the preview in CMDdy).
	Hostname string `json:"hostname"`
	// HostIDs: hosts shown (empty = every enabled host with a health check).
	HostIDs []int64 `json:"host_ids"`
	// Names: optional public names per host id (string key), instead of the host name.
	Names       map[string]string `json:"names"`
	ShowLatency bool              `json:"show_latency"`
	ShowUptime  bool              `json:"show_uptime"`
}

// DefaultStatusPageSettings returns the defaults.
func DefaultStatusPageSettings() StatusPageSettings {
	return StatusPageSettings{Title: "Service status", ShowUptime: true, ShowLatency: false, HostIDs: []int64{}, Names: map[string]string{}}
}

// Normalized fills in defaults.
func (s StatusPageSettings) Normalized() StatusPageSettings {
	s.Title = strings.TrimSpace(s.Title)
	if s.Title == "" {
		s.Title = "Service status"
	}
	s.Hostname = strings.ToLower(strings.TrimSpace(s.Hostname))
	if s.HostIDs == nil {
		s.HostIDs = []int64{}
	}
	if s.Names == nil {
		s.Names = map[string]string{}
	}
	return s
}

// StatusDir is where the status page files are written.
func StatusDir(dataDir string) string { return filepath.Join(dataDir, "status") }
