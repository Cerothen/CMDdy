package models

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// HostMaintenance is a host's maintenance mode. While it is active, visitors get a
// "down for maintenance" page (503) instead of the site, except from the bypass
// addresses, and backend health alerts for the host are muted.
//
// Every web host's Caddyfile block holds the file-switched maintenance page, so turning
// maintenance on or off needs no reload. On switches it on now; Start and End (RFC 3339,
// optional) schedule a window.
type HostMaintenance struct {
	On      bool   `json:"on,omitempty"`
	Start   string `json:"start,omitempty"`
	End     string `json:"end,omitempty"`
	Message string `json:"message,omitempty"`
	Bypass  string `json:"bypass,omitempty"` // IPs / CIDRs that still reach the site, one per line
}

func parseMaintTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, f := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(f, s, time.Local); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// StartTime and EndTime return the scheduled window (ok false when unset).
func (m HostMaintenance) StartTime() (time.Time, bool) { return parseMaintTime(m.Start) }

// EndTime returns the scheduled end.
func (m HostMaintenance) EndTime() (time.Time, bool) { return parseMaintTime(m.End) }

// ActiveAt reports whether maintenance is in effect at t.
func (m HostMaintenance) ActiveAt(t time.Time) bool {
	end, hasEnd := m.EndTime()
	if hasEnd && !t.Before(end) {
		return false
	}
	if m.On {
		return true
	}
	start, hasStart := m.StartTime()
	return hasStart && !t.Before(start)
}

// MaintenanceLogMark is in the access log line of every request answered with the
// maintenance page (log_append cmddy_event maintenance). Such answers are expected, so
// they are not counted as errors.
const MaintenanceLogMark = `"cmddy_event":"maintenance"`

// MaintenanceDir is where the maintenance pages of active hosts are written.
func MaintenanceDir(dataDir string) string { return filepath.Join(dataDir, "maintenance") }

// MaintenanceFile is the page file of one host.
func MaintenanceFile(id int64) string { return "host-" + strconv.FormatInt(id, 10) + ".html" }
