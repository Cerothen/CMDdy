package caddy

import (
	"encoding/json"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

type hostCounter struct {
	accesses        float64
	bandwidth       float64
	errors          float64
	totalDurationMs float64
	upgrades        float64 // WebSocket connections (left out of the response time)
	lastAccess      string
}

// SiteStatsTracker aggregates per-host HTTP telemetry from Caddy structured access logs.
type SiteStatsTracker struct {
	mu       sync.RWMutex
	byDomain map[string]*hostCounter
}

// NewSiteStatsTracker creates a new tracker.
func NewSiteStatsTracker() *SiteStatsTracker {
	return &SiteStatsTracker{
		byDomain: make(map[string]*hostCounter),
	}
}

type caddyAccessLog struct {
	Logger    string  `json:"logger"`
	Duration  float64 `json:"duration"`
	Size      float64 `json:"size"`
	BytesRead float64 `json:"bytes_read"`
	Status    int     `json:"status"`
	Request   struct {
		Host    string              `json:"host"`
		URI     string              `json:"uri"`
		Headers map[string][]string `json:"headers"`
	} `json:"request"`
}

// RecordLogLine inspects a Caddy log line and updates per-host stats if it is an HTTP access log.
func (t *SiteStatsTracker) RecordLogLine(line string) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "{") {
		return
	}

	var entry caddyAccessLog
	if err := json.Unmarshal([]byte(trimmed), &entry); err != nil {
		return
	}
	if !strings.HasPrefix(entry.Logger, "http.log.access") {
		return
	}

	host := normalizeHost(entry.Request.Host)
	if host == "" {
		return
	}

	reqBytes := entry.BytesRead
	if vals := entry.Request.Headers["Content-Length"]; reqBytes == 0 && len(vals) > 0 {
		reqBytes = parseLeadingNumber(vals[0])
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.byDomain[host]
	if !ok {
		c = &hostCounter{}
		t.byDomain[host] = c
	}
	c.accesses++
	c.bandwidth += entry.Size + reqBytes
	// The maintenance page answers 503 on purpose: not an error.
	if entry.Status >= 500 && !strings.Contains(trimmed, models.MaintenanceLogMark) {
		c.errors++
	}
	if models.IsUpgrade(entry.Status, entry.Request.Headers) {
		// A WebSocket's duration is how long it stayed open, not how fast the page answered.
		c.upgrades++
	} else {
		c.totalDurationMs += entry.Duration * 1000.0
	}
	c.lastAccess = time.Now().Format(time.RFC3339)
}

// Snapshot returns computed SiteStats for each provided host.
func (t *SiteStatsTracker) Snapshot(hosts []models.Host) []models.SiteStats {
	t.mu.RLock()
	defer t.mu.RUnlock()

	out := make([]models.SiteStats, 0, len(hosts))
	for _, h := range hosts {
		st := models.SiteStats{
			HostID:    h.ID,
			HostName:  h.Name,
			Hostnames: h.Hostnames,
		}
		var totalDur, upgrades float64
		patterns := map[string]bool{}
		for _, raw := range models.SplitList(h.Hostnames) {
			if dom := normalizeHost(raw); dom != "" {
				patterns[dom] = true
			}
		}
		for dom, c := range t.byDomain {
			if !matchesAny(dom, patterns) {
				continue
			}
			{
				st.Accesses += c.accesses
				st.Bandwidth += c.bandwidth
				st.Errors += c.errors
				totalDur += c.totalDurationMs
				upgrades += c.upgrades
				if c.lastAccess > st.LastAccess {
					st.LastAccess = c.lastAccess
				}
			}
		}
		if n := st.Accesses - upgrades; n > 0 {
			st.AvgLatencyMs = totalDur / n
		}
		out = append(out, st)
	}
	return out
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimPrefix(h, "http://")
	h = strings.TrimPrefix(h, "https://")
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = hostOnly
	}
	return h
}

func parseLeadingNumber(s string) float64 {
	n := 0.0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			break
		}
		n = n*10 + float64(ch-'0')
	}
	return n
}

// matchesAny reports whether a request host matches one of the configured hostnames,
// supporting Caddy-style single-label wildcards (*.example.com).
func matchesAny(host string, patterns map[string]bool) bool {
	if patterns[host] {
		return true
	}
	if i := strings.IndexByte(host, '.'); i > 0 {
		if patterns["*"+host[i:]] {
			return true
		}
	}
	return false
}

// Reset clears all collected statistics.
func (t *SiteStatsTracker) Reset() {
	t.mu.Lock()
	t.byDomain = make(map[string]*hostCounter)
	t.mu.Unlock()
}
