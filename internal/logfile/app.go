package logfile

import (
	"io"
	"strings"
	"sync/atomic"
	"time"
)

// App is the output of CMDdy's own log (log.SetOutput): the console, which the system
// service keeps, and logs/cmddy/cmddy.log.
type App struct {
	File    *Writer
	console io.Writer // nil: there is none (Windows service)
	central atomic.Bool
}

// NewApp returns the log output for a data folder. Without a console the file is on from
// the start.
func NewApp(dataDir string, console io.Writer) *App {
	a := &App{File: New(CMDdyPath(dataDir)), console: console}
	if console == nil {
		a.File.SetFormat(Standard)
	}
	return a
}

// Centralize sends the log to the file instead of the console (config.yaml central_logs).
func (a *App) Centralize() { a.central.Store(true) }

// Effective is the format used for the stored setting ("" = never chosen). The file can't
// be off when it replaces the console, and is on by default when there is no console.
func (a *App) Effective(stored string) string {
	switch {
	case a == nil:
		if stored == "" {
			return Off
		}
	case a.central.Load() && (stored == "" || stored == Off), a.console == nil && stored == "":
		return Standard
	case stored == "":
		return Off
	}
	return stored
}

// Apply uses the stored setting.
func (a *App) Apply(stored string) {
	if a != nil {
		a.File.SetFormat(a.Effective(stored))
	}
}

// Write takes one message of the log package, with its date and time prefix.
func (a *App) Write(p []byte) (int, error) {
	if a.File.Enabled() {
		msg := strings.TrimSpace(string(p))
		const stamp = "2006/01/02 15:04:05"
		if len(msg) > len(stamp) {
			if _, err := time.Parse(stamp, msg[:len(stamp)]); err == nil {
				msg = strings.TrimSpace(msg[len(stamp):])
			}
		}
		level := "info"
		if strings.HasPrefix(msg, "WARNING") {
			level = "warn"
		}
		a.File.Event(time.Now(), level, "", msg)
		if a.central.Load() {
			return len(p), nil
		}
	}
	if a.console == nil {
		return len(p), nil
	}
	return a.console.Write(p)
}
