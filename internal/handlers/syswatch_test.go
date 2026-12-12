package handlers

import (
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
	"github.com/Cerothen/CMDdy/internal/sysinfo"
)

func sysChannels(ws ...models.NotifyWhen) func(string) []models.NotifyChannel {
	return func(kind string) []models.NotifyChannel {
		var out []models.NotifyChannel
		for i, w := range ws {
			w = w.Normalized()
			if w.Wants(kind) {
				out = append(out, models.NotifyChannel{ID: string(rune('a' + i)), Enabled: true, When: w})
			}
		}
		return out
	}
}

func sysSample(cpu, mem float64, disk float64) sysinfo.Info {
	return sysinfo.Info{Hostname: "box", CPUAvailable: true, CPUPercent: cpu, MemAvailable: true, MemTotal: 8 << 30, MemUsed: uint64(mem / 100 * (8 << 30)), MemPct: mem,
		Disks: []sysinfo.Disk{{Path: "/", Total: 100 << 30, Free: uint64((100 - disk) / 100 * (100 << 30)), Pct: disk}}}
}

func kinds(evs []notify.Event) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Kind+" "+e.Title)
	}
	return out
}

// High CPU and memory notify only once they last the sustain time; storage at once.
// Each notifies once, and once more when clearly back to normal.
func TestSystemEventsSustainAndRecover(t *testing.T) {
	ch := sysChannels(models.NotifyWhen{Events: []string{models.NotifySystemCPU, models.NotifySystemMemory, models.NotifySystemDisk}})
	w := newSysWatch()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }

	if evs := systemEvents(w, sysSample(95, 50, 92), ch, at(0)); len(evs) != 1 || evs[0].Kind != models.NotifySystemDisk ||
		!strings.Contains(evs[0].Message, "8.0 GB free of 100.0 GB") {
		t.Fatalf("minute 0: %v", kinds(evs))
	}
	for m := 1; m < 5; m++ {
		if evs := systemEvents(w, sysSample(95, 50, 92), ch, at(m)); len(evs) != 0 {
			t.Fatalf("minute %d: %v", m, kinds(evs))
		}
	}
	evs := systemEvents(w, sysSample(97, 50, 92), ch, at(5))
	if len(evs) != 1 || evs[0].Title != "High CPU use on box" || !strings.Contains(evs[0].Message, "for 5 minutes; it is now 97%") {
		t.Fatalf("minute 5: %v %+v", kinds(evs), evs)
	}
	// Just under the threshold is not "back to normal" yet; clearly under is.
	if evs := systemEvents(w, sysSample(88, 50, 92), ch, at(6)); len(evs) != 0 {
		t.Fatalf("hovering: %v", kinds(evs))
	}
	evs = systemEvents(w, sysSample(40, 50, 50), ch, at(7))
	if len(evs) != 2 {
		t.Fatalf("recovery: %v", kinds(evs))
	}
	for _, e := range evs {
		if !strings.Contains(e.Title, "back to normal") || !strings.HasSuffix(e.Key, ":ok") {
			t.Errorf("recovery event %+v", e)
		}
	}
	// A dip below the threshold restarts the sustain time.
	for m, cpu := range []float64{95, 95, 60, 95, 95, 95, 95} {
		if evs := systemEvents(w, sysSample(cpu, 50, 50), ch, at(10+m)); len(evs) != 0 {
			t.Fatalf("dip, minute %d: %v", m, kinds(evs))
		}
	}
}

// Channels with different thresholds each get their own message.
func TestSystemEventsPerChannelThresholds(t *testing.T) {
	ev := []string{models.NotifySystemMemory}
	ch := sysChannels(models.NotifyWhen{Events: ev, MemPercent: 80, SustainSeconds: 60}, models.NotifyWhen{Events: ev, MemPercent: 95, SustainSeconds: 60})
	w := newSysWatch()
	t0 := time.Now()
	systemEvents(w, sysSample(0, 85, 0), ch, t0)
	evs := systemEvents(w, sysSample(0, 85, 0), ch, t0.Add(time.Minute))
	if len(evs) != 1 || !strings.Contains(evs[0].Message, "at or above 80% for 1 minute") {
		t.Fatalf("85%%: %v", kinds(evs))
	}
	if !evs[0].Match(models.NotifyWhen{MemPercent: 80, SustainSeconds: 60}) || evs[0].Match(models.NotifyWhen{MemPercent: 95, SustainSeconds: 60}) {
		t.Error("match picks the wrong channels")
	}
	systemEvents(w, sysSample(0, 97, 0), ch, t0.Add(2*time.Minute))
	evs = systemEvents(w, sysSample(0, 97, 0), ch, t0.Add(3*time.Minute))
	if len(evs) != 1 || !evs[0].Match(models.NotifyWhen{MemPercent: 95, SustainSeconds: 60}) {
		t.Fatalf("97%%: %v", kinds(evs))
	}
}

// Old and new channels get the system events' default thresholds.
func TestSystemAlertDefaults(t *testing.T) {
	w := models.NotifyWhen{CPUPercent: 150, SustainSeconds: 5}.Normalized()
	if w.CPUPercent != 90 || w.MemPercent != 90 || w.DiskPercent != 90 || w.SustainSeconds != 300 {
		t.Errorf("normalized: %+v", w)
	}
	if !models.DefaultNotifyWhen().Wants(models.NotifySystemDisk) {
		t.Error("new channels don't get storage alerts")
	}
}
