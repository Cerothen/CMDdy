package tunnel

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/logfile"
)

// LogPath is the file tunnel log lines are appended to when the tunnel's "write log to
// file" setting is on.
func (m *Manager) LogPath() string { return filepath.Join(m.Dir(), "tunnel.log") }

// SetFileLog turns writing the log to LogPath on or off.
func (m *Manager) SetFileLog(on bool) {
	m.mu.Lock()
	if m.file == nil {
		m.file = logfile.New(m.LogPath())
	}
	m.file.SetEnabled(on)
	m.mu.Unlock()
}

// ReadLog returns up to the last n lines: from the log file when writing it is on,
// otherwise from memory (the last 300 lines).
func (m *Manager) ReadLog(n int) []LogLine {
	m.mu.Lock()
	on := m.file.Enabled()
	m.mu.Unlock()
	var out []LogLine
	if on {
		for _, p := range []string{m.LogPath() + ".1", m.LogPath()} {
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			for sc.Scan() {
				ts, text, ok := strings.Cut(sc.Text(), " ")
				t, err := time.Parse(time.RFC3339Nano, ts)
				if !ok || err != nil {
					continue
				}
				out = append(out, LogLine{Time: t, Text: text})
				if len(out) > 2*n {
					out = append(out[:0], out[len(out)-n:]...)
				}
			}
			_ = f.Close()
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
