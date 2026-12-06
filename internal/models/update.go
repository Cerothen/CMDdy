package models

import "strings"

// Update check modes.
const (
	UpdateOff    = "off"    // no scheduled checks (Check now still works)
	UpdateNotify = "notify" // check on a schedule and notify about a new release
	UpdateAuto   = "auto"   // check on a schedule and install a new release
)

// Update channels.
const (
	UpdateStable     = "stable"     // full releases only
	UpdatePrerelease = "prerelease" // pre-releases (beta, rc) as well
)

// UpdateSettings configures CMDdy's own update check.
type UpdateSettings struct {
	Mode    string `json:"mode"`
	Channel string `json:"channel"`
	// IntervalHours is the time between scheduled checks (1 to 720).
	IntervalHours int `json:"interval_hours"`
}

// DefaultUpdateSettings returns the defaults: notify about stable releases once a day.
func DefaultUpdateSettings() UpdateSettings {
	return UpdateSettings{Mode: UpdateNotify, Channel: UpdateStable, IntervalHours: 24}
}

// Normalized fills in defaults and clamps the interval.
func (s UpdateSettings) Normalized() UpdateSettings {
	d := DefaultUpdateSettings()
	s.Mode = strings.ToLower(strings.TrimSpace(s.Mode))
	switch s.Mode {
	case UpdateOff, UpdateNotify, UpdateAuto:
	default:
		s.Mode = d.Mode
	}
	s.Channel = strings.ToLower(strings.TrimSpace(s.Channel))
	if s.Channel != UpdatePrerelease {
		s.Channel = UpdateStable
	}
	switch {
	case s.IntervalHours <= 0:
		s.IntervalHours = d.IntervalHours
	case s.IntervalHours > 720:
		s.IntervalHours = 720
	}
	return s
}
