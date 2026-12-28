package threat

import (
	"fmt"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// maxScanTracked caps the IPs tracked for scanner detection; past it the oldest are dropped.
const maxScanTracked = 50000

// scanTrack is what one client (or network) did recently, for scanner detection.
type scanTrack struct {
	probes   []time.Time
	notFound map[string]time.Time // distinct paths answered 404
	unknown  []time.Time          // requests to hostnames, IPs or ports no host serves
	last     time.Time
}

func trimTimes(list []time.Time, since time.Time) []time.Time {
	out := list[:0]
	for _, t := range list {
		if t.After(since) {
			out = append(out, t)
		}
	}
	return out
}

func cleanPath(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	return uri
}

// scannerWindow returns the policy's counting window.
func scannerWindow(sc models.ScannerPolicy) time.Duration {
	if sc.Window <= 0 {
		return 5 * time.Minute
	}
	return time.Duration(sc.Window) * time.Second
}

// AgentList splits the scanner agent list: one entry per line. Commas are kept, user agents
// may contain them.
func AgentList(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// browserAgents are user agents of normal browsers, which no scanner agent entry may match.
var browserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0",
	"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
}

// agentMatches reports whether a user agent contains a scanner agent entry.
func agentMatches(entry, agent string) bool { return wildMatch("*"+entry+"*", agent) }

// MatchesBrowser reports whether a scanner agent entry would also ban normal browsers.
func MatchesBrowser(entry string) bool {
	for _, ua := range browserAgents {
		if agentMatches(entry, ua) {
			return true
		}
	}
	return false
}

// scanRequest is what scanner detection looks at in one request.
type scanRequest struct {
	ip     string
	known  bool   // a host serves the requested hostname
	target string // the requested host, with its port
	uri    string
	agent  string
	status int
}

// scanLocked records one request for scanner detection and returns why the client should be
// banned ("" = not yet).
func (e *Engine) scanLocked(r scanRequest, now time.Time) string {
	sc := e.settings.Scanner
	if !sc.Enabled {
		return ""
	}
	if sc.BanAgents && r.agent != "" {
		for _, a := range AgentList(sc.Agents) {
			if agentMatches(a, r.agent) {
				return fmt.Sprintf("known scanner agent %q", a)
			}
		}
	}
	since := now.Add(-scannerWindow(sc))
	key := sc.Group(r.ip)
	t := e.scans[key]
	if t == nil {
		if len(e.scans) >= maxScanTracked {
			e.pruneScansLocked(now, true)
		}
		t = &scanTrack{notFound: map[string]time.Time{}}
		e.scans[key] = t
	}
	t.last = now
	from := ""
	if key != r.ip {
		from = " from " + key
	}
	path := cleanPath(r.uri)
	missing := r.known && r.status == 404
	probe := sc.ProbePaths != "" && pathMatches(sc.ProbePaths, path)
	if sc.ProbeHits > 0 && (probe || (sc.MissingPHP && missing && strings.HasSuffix(strings.ToLower(path), ".php"))) {
		t.probes = append(trimTimes(t.probes, since), now)
		if len(t.probes) >= sc.ProbeHits {
			return fmt.Sprintf("%d probe requests%s (last: %s)", len(t.probes), from, path)
		}
	}
	if !r.known {
		if sc.UnknownHosts > 0 {
			t.unknown = append(trimTimes(t.unknown, since), now)
			if len(t.unknown) >= sc.UnknownHosts {
				return fmt.Sprintf("%d requests to hostnames or ports with no host%s (last: %s)", len(t.unknown), from, r.target)
			}
		}
		return ""
	}
	if sc.SpareActive && !probe && r.status >= 200 && r.status < 300 {
		e.goodLocked(r.ip, now)
	}
	if sc.NotFound > 0 && missing && !models.IsFillerPath(path) && !(sc.SpareActive && e.activeLocked(r.ip, since)) {
		for p, at := range t.notFound {
			if !at.After(since) {
				delete(t.notFound, p)
			}
		}
		t.notFound[strings.ToLower(path)] = now
		if len(t.notFound) >= sc.NotFound {
			return fmt.Sprintf("%d different missing paths%s (last: %s)", len(t.notFound), from, path)
		}
	}
	return ""
}

// goodLocked remembers a successful request of ip, keeping the newest ActiveRequests.
func (e *Engine) goodLocked(ip string, now time.Time) {
	list, ok := e.good[ip]
	if !ok && len(e.good) >= maxScanTracked {
		return
	}
	if len(list) >= models.ActiveRequests {
		list = append(list[:0], list[1:]...)
	}
	e.good[ip] = append(list, now)
}

// activeLocked reports whether ip had ActiveRequests successful requests after since.
func (e *Engine) activeLocked(ip string, since time.Time) bool {
	list := e.good[ip]
	return len(list) >= models.ActiveRequests && list[0].After(since)
}

// pruneScansLocked forgets clients idle for longer than the window (all but the newest
// half when full is set and that is not enough).
func (e *Engine) pruneScansLocked(now time.Time, full bool) {
	since := now.Add(-scannerWindow(e.settings.Scanner))
	for ip, t := range e.scans {
		if !t.last.After(since) {
			delete(e.scans, ip)
		}
	}
	for ip, list := range e.good {
		if !list[len(list)-1].After(since) {
			delete(e.good, ip)
		}
	}
	if !full || len(e.scans) < maxScanTracked {
		return
	}
	cut := now.Add(-scannerWindow(e.settings.Scanner) / 2)
	for ip, t := range e.scans {
		if !t.last.After(cut) || len(e.scans) >= maxScanTracked {
			delete(e.scans, ip)
		}
	}
}

// banDuration applies repeat-offender doubling (capped at MaxBanTime) to a base ban length.
func (e *Engine) banDuration(ip string, base int, settings models.ThreatSettings, now time.Time) time.Duration {
	if base <= 0 {
		return 0
	}
	dur := time.Duration(base) * time.Second
	if settings.MaxBanTime > base {
		// Repeat offenders (banned in the last 30 days) get twice the previous ban.
		maxDur := time.Duration(settings.MaxBanTime) * time.Second
		prev := e.db.PreviousBanCount(ip, now.AddDate(0, 0, -30))
		for i := 0; i < prev && dur < maxDur; i++ {
			dur *= 2
		}
		if dur > maxDur {
			dur = maxDur
		}
	}
	return dur
}
