package handlers

import (
	"fmt"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
	"github.com/Cerothen/CMDdy/internal/sysinfo"
)

// sysHysteresis is how far (percentage points) a value must fall below its threshold
// before a high-use condition counts as over, so a value hovering at the line doesn't
// send a message every minute.
const sysHysteresis = 5

// sysCond is the state of one condition (one metric and one channel's threshold).
type sysCond struct {
	since  time.Time // first sample at or above the threshold; zero = below
	active bool      // the high-use message was sent
	peak   float64
}

// sysWatch tracks high CPU, memory and storage use between samples.
type sysWatch struct{ conds map[string]*sysCond }

func newSysWatch() *sysWatch { return &sysWatch{conds: map[string]*sysCond{}} }

// step adds a sample to a condition. fire: it has stayed at or above thr for sustain;
// clear: it was active and is now clearly below thr. peak is the highest value seen.
func (w *sysWatch) step(key string, v float64, thr int, sustain time.Duration, now time.Time) (fire, clear bool, peak float64) {
	c := w.conds[key]
	if c == nil {
		c = &sysCond{}
		w.conds[key] = c
	}
	switch {
	case v >= float64(thr):
		if c.since.IsZero() {
			c.since = now
		}
		c.peak = max(c.peak, v)
		if !c.active && now.Sub(c.since) >= sustain {
			c.active, fire = true, true
		}
	case v < float64(thr-sysHysteresis) || !c.active:
		clear = c.active
		peak = c.peak
		*c = sysCond{}
		return fire, clear, peak
	}
	return fire, clear, c.peak
}

// prune forgets conditions no channel asks about any more.
func (w *sysWatch) prune(seen map[string]bool) {
	for k := range w.conds {
		if !seen[k] {
			delete(w.conds, k)
		}
	}
}

// sysMetric is one value that can be too high.
type sysMetric struct {
	kind, key, name string
	high            string // title start: "High CPU use"
	value           float64
	detail          string
	threshold       func(models.NotifyWhen) int
	sustained       bool // must last the channel's SustainSeconds (CPU, memory)
}

func gib(b uint64) string { return fmt.Sprintf("%.1f GB", float64(b)/(1<<30)) }

// systemEvents turns one sample into notifications. Channels with the same threshold
// (and sustain time) share a condition; each event's Match picks exactly those channels.
func systemEvents(w *sysWatch, in sysinfo.Info, wants func(kind string) []models.NotifyChannel, now time.Time) []notify.Event {
	host := in.Hostname
	if host == "" {
		host = "the server"
	}
	var ms []sysMetric
	if in.CPUAvailable {
		ms = append(ms, sysMetric{kind: models.NotifySystemCPU, key: "cpu", name: "CPU use", high: "High CPU use", value: in.CPUPercent,
			threshold: func(nw models.NotifyWhen) int { return nw.CPUPercent }, sustained: true})
	}
	if in.MemAvailable && in.MemTotal > 0 {
		ms = append(ms, sysMetric{kind: models.NotifySystemMemory, key: "mem", name: "Memory use", high: "High memory use", value: in.MemPct,
			detail:    fmt.Sprintf(": %s of %s", gib(in.MemUsed), gib(in.MemTotal)),
			threshold: func(nw models.NotifyWhen) int { return nw.MemPercent }, sustained: true})
	}
	for _, d := range in.Disks {
		if d.Total == 0 {
			continue
		}
		ms = append(ms, sysMetric{kind: models.NotifySystemDisk, key: "disk:" + d.Path, name: "Storage use of " + d.Path, high: "High storage use of " + d.Path, value: d.Pct,
			detail:    fmt.Sprintf(", %s free of %s", gib(d.Free), gib(d.Total)),
			threshold: func(nw models.NotifyWhen) int { return nw.DiskPercent }})
	}

	var out []notify.Event
	seen := map[string]bool{}
	for _, m := range ms {
		type tuple struct{ thr, sustain int }
		tuples := map[tuple]bool{}
		for _, c := range wants(m.kind) {
			t := tuple{thr: m.threshold(c.When)}
			if m.sustained {
				t.sustain = c.When.SustainSeconds
			}
			tuples[t] = true
		}
		for t := range tuples {
			key := fmt.Sprintf("sys:%s:%d:%d", m.key, t.thr, t.sustain)
			seen[key] = true
			fire, clear, peak := w.step(key, m.value, t.thr, time.Duration(t.sustain)*time.Second, now)
			if !fire && !clear {
				continue
			}
			match := func(nw models.NotifyWhen) bool {
				return m.threshold(nw) == t.thr && (!m.sustained || nw.SustainSeconds == t.sustain)
			}
			ev := notify.Event{Kind: m.kind, Key: key, Match: match, Time: now}
			if fire {
				ev.Title = m.high + " on " + host
				ev.Message = fmt.Sprintf("%s is at %.0f%%%s (alert at %d%%).", m.name, m.value, m.detail, t.thr)
				if m.sustained {
					ev.Message = fmt.Sprintf("%s has stayed at or above %d%% for %s; it is now %.0f%%%s.",
						m.name, t.thr, durWords(t.sustain), m.value, m.detail)
				}
			} else {
				ev.Key += ":ok"
				ev.Title = fmt.Sprintf("%s back to normal on %s", m.name, host)
				ev.Message = fmt.Sprintf("%s is down to %.0f%%%s (it reached %.0f%%).", m.name, m.value, m.detail, peak)
			}
			out = append(out, ev)
		}
	}
	w.prune(seen)
	return out
}

// durWords writes seconds as "5 minutes" / "1 hour".
func durWords(sec int) string {
	d := time.Duration(sec) * time.Second
	switch {
	case d%time.Hour == 0:
		return unitCount(int(d/time.Hour), "hour")
	case d%time.Minute == 0:
		return unitCount(int(d/time.Minute), "minute")
	}
	return unitCount(sec, "second")
}

func unitCount(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// runSystemChecks samples the host's CPU, memory and storage every minute and notifies
// when use stays high (and again when it is back to normal).
func (h *Handler) runSystemChecks(stop <-chan struct{}) {
	var s sysinfo.Sampler // its own sampler: the dashboard's measures over its own interval
	w := newSysWatch()
	s.Sample(h.dataDir)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if len(h.notifier.Wants(models.NotifySystemCPU))+len(h.notifier.Wants(models.NotifySystemMemory))+len(h.notifier.Wants(models.NotifySystemDisk)) == 0 {
			w.prune(nil)
			continue
		}
		for _, ev := range systemEvents(w, s.Sample(h.dataDir), h.notifier.Wants, time.Now()) {
			h.notifier.Notify(ev)
		}
	}
}
