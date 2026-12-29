package tunnel

import (
	"github.com/Cerothen/CMDdy/internal/logfile"
)

// LogPath is the file tunnel log lines are appended to when the tunnel's log file is on.
func (m *Manager) LogPath() string { return logfile.TunnelPath(m.DataDir) }

// SetLogFormat sets the format of the log file: off, standard or json.
func (m *Manager) SetLogFormat(format string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.file == nil {
		m.file = logfile.New(m.LogPath())
	}
	m.file.SetFormat(format)
}

// ReadLog returns up to the last n lines: from the log files when writing them is on,
// otherwise from memory (the last 300 lines).
func (m *Manager) ReadLog(n int) []LogLine {
	m.mu.Lock()
	file := m.file
	m.mu.Unlock()
	var out []LogLine
	if file.Enabled() {
		for _, e := range file.Tail(n) {
			out = append(out, LogLine{Time: e.Time, Text: e.Text})
		}
	}
	if out == nil {
		out = m.Status().Logs
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}
