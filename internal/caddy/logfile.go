package caddy

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/logfile"
)

// logFiles splits Caddy's output into the application log and the access log.
type logFiles struct {
	app, access *logfile.Writer
}

func newLogFiles(dataDir string) logFiles {
	return logFiles{app: logfile.New(logfile.CaddyPath(dataDir)), access: logfile.New(logfile.AccessPath(dataDir))}
}

// write sends a line of Caddy's or the supervisor's output to its file.
func (f logFiles) write(t time.Time, stream, line string) {
	if !f.app.Enabled() && !f.access.Enabled() {
		return
	}
	isJSON := strings.HasPrefix(line, "{")
	// Quotes inside values are escaped, so this only matches the entry's own logger.
	if isJSON && strings.Contains(line, `"logger":"http.log.access`) {
		if f.access.Format() == logfile.Standard {
			f.access.Line(accessText(t, line))
		} else {
			f.access.Line(line)
		}
		return
	}
	switch f.app.Format() {
	case logfile.JSON:
		if isJSON {
			f.app.Line(line)
			return
		}
	case logfile.Standard:
		if isJSON {
			f.app.Line(appText(t, line))
			return
		}
	default:
		return
	}
	level, logger := "info", ""
	if s, ok := strings.CutPrefix(line, "[supervisor] "); ok {
		line, logger = s, "supervisor"
		if stream == "stderr" {
			level = "warn"
		}
	}
	f.app.Event(t, level, logger, line)
}

// appText is a Caddy message as text: the message, then its other fields as JSON.
func appText(t time.Time, line string) string {
	var m map[string]any
	if json.Unmarshal([]byte(line), &m) != nil {
		return logfile.StandardLine(t, "info", "", line)
	}
	str := func(k string) string { s, _ := m[k].(string); return s }
	level, logger, msg := str("level"), str("logger"), str("msg")
	for _, k := range []string{"level", "logger", "msg", "ts"} {
		delete(m, k)
	}
	if len(m) > 0 {
		if b, err := json.Marshal(m); err == nil {
			msg += " " + string(b)
		}
	}
	return logfile.StandardLine(t, level, logger, msg)
}

// accessText is a request as text: client, method, URL, status, size, time and agent.
func accessText(t time.Time, line string) string {
	var e struct {
		Level   string `json:"level"`
		Request struct {
			RemoteIP string              `json:"remote_ip"`
			ClientIP string              `json:"client_ip"`
			Proto    string              `json:"proto"`
			Method   string              `json:"method"`
			Host     string              `json:"host"`
			URI      string              `json:"uri"`
			Headers  map[string][]string `json:"headers"`
		} `json:"request"`
		Status   int     `json:"status"`
		Size     int64   `json:"size"`
		Duration float64 `json:"duration"`
	}
	if json.Unmarshal([]byte(line), &e) != nil {
		return logfile.StandardLine(t, "info", "", line)
	}
	r := e.Request
	ip := r.ClientIP
	if ip == "" {
		ip = r.RemoteIP
	}
	agent := "-"
	if ua := r.Headers["User-Agent"]; len(ua) > 0 {
		agent = ua[0]
	}
	return logfile.StandardLine(t, e.Level, "", fmt.Sprintf("%s %s %s%s %s %d %dB %.1fms %q", ip, r.Method, r.Host, r.URI, r.Proto, e.Status, e.Size, e.Duration*1000, agent))
}

// SetLogFormats sets the formats of the application and access log files.
func (s *Supervisor) SetLogFormats(app, access string) {
	s.logBuffer.files.app.SetFormat(app)
	s.logBuffer.files.access.SetFormat(access)
}
