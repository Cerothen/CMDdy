package tunnel

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LogFileMax is the size at which tunnel.log is rotated to tunnel.log.1.
const LogFileMax = 5 << 20

// LogPath is the file every tunnel log line is appended to, so the log survives restarts.
func (m *Manager) LogPath() string { return filepath.Join(m.Dir(), "tunnel.log") }

// writeLogLocked appends one line to the log file; errors are ignored (the in-memory
// log still has the line).
func (m *Manager) writeLogLocked(l LogLine) {
	if m.DataDir == "" {
		return
	}
	p := m.LogPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	if fi, err := os.Stat(p); err == nil && fi.Size() > LogFileMax {
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	text := strings.NewReplacer("\r", " ", "\n", " ").Replace(l.Text)
	_, _ = f.WriteString(l.Time.UTC().Format(time.RFC3339Nano) + " " + text + "\n")
	_ = f.Close()
}

// ReadLog returns up to the last n lines of the log file (the rotated file first),
// falling back to the in-memory log when there is no file.
func (m *Manager) ReadLog(n int) []LogLine {
	var out []LogLine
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
	if out == nil {
		out = m.Status().Logs
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}
