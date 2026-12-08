package threat

import (
	"fmt"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// maxScanTracked caps the IPs tracked for scanner detection; past it the oldest are dropped.
const maxScanTracked = 50000

// scanTrack is what one client did recently, for scanner detection.
type scanTrack struct {
	probes   []time.Time
	probe    string               // last probe path, for the ban reason
	notFound map[string]time.Time // distinct paths answered 404
	unknown  []time.Time          // requests to hostnames, IPs or ports no host serves
	target   string               // last unknown target, for the ban reason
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

// scanLocked records one request for scanner detection and returns why the client should be
// banned ("" = not yet). known is false when no host serves the requested hostname.
func (e *Engine) scanLocked(ip string, known bool, target, uri string, status int, now time.Time) string {
	sc := e.settings.Scanner
	if !sc.Enabled {
		return ""
	}
	since := now.Add(-scannerWindow(sc))
	t := e.scans[ip]
	if t == nil {
		if len(e.scans) >= maxScanTracked {
			e.pruneScansLocked(now, true)
		}
		t = &scanTrack{notFound: map[string]time.Time{}}
		e.scans[ip] = t
	}
	t.last = now
	path := cleanPath(uri)
	if sc.ProbeHits > 0 && sc.ProbePaths != "" && pathMatches(sc.ProbePaths, path) {
		t.probes = append(trimTimes(t.probes, since), now)
		t.probe = path
		if len(t.probes) >= sc.ProbeHits {
			return fmt.Sprintf("%d probe requests (last: %s)", len(t.probes), t.probe)
		}
	}
	if !known {
		if sc.UnknownHosts > 0 {
			t.unknown = append(trimTimes(t.unknown, since), now)
			t.target = target
			if len(t.unknown) >= sc.UnknownHosts {
				return fmt.Sprintf("%d requests to hostnames or ports with no host (last: %s)", len(t.unknown), t.target)
			}
		}
		return ""
	}
	if sc.NotFound > 0 && status == 404 && !models.IsFillerPath(path) {
		for p, at := range t.notFound {
			if !at.After(since) {
				delete(t.notFound, p)
			}
		}
		t.notFound[strings.ToLower(path)] = now
		if len(t.notFound) >= sc.NotFound {
			return fmt.Sprintf("%d different missing paths (last: %s)", len(t.notFound), path)
		}
	}
	return ""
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
