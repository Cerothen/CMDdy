package handlers

import (
	"fmt"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
)

// spikeSample is one host's cumulative request and 5xx counters at a moment.
type spikeSample struct {
	at       time.Time
	requests float64
	errors   float64
}

// spikeWindow is how far back a server-error spike is measured.
const spikeWindow = 5 * time.Minute

// runErrorSpikeChecks samples every host's counters each minute and notifies when the
// server errors (5xx) of the last five minutes pass the configured count and share.
func (h *Handler) runErrorSpikeChecks(stop <-chan struct{}) {
	hist := map[int64][]spikeSample{}
	active := map[int64]bool{}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		// Detect with the loosest thresholds; each channel's own are checked by Match.
		minErrors, minPercent := 0, 0
		for _, c := range h.notifier.Wants(models.NotifyErrorSpike) {
			if minErrors == 0 || c.When.SpikeErrors < minErrors {
				minErrors = c.When.SpikeErrors
			}
			if minPercent == 0 || c.When.SpikePercent < minPercent {
				minPercent = c.When.SpikePercent
			}
		}
		if minErrors == 0 {
			continue
		}
		hosts, err := h.db.ListHosts()
		if err != nil {
			continue
		}
		now := time.Now()
		for _, st := range h.supervisor.SiteStats(hosts) {
			list := append(hist[st.HostID], spikeSample{now, st.Accesses, st.Errors})
			for len(list) > 1 && now.Sub(list[0].at) > spikeWindow+30*time.Second {
				list = list[1:]
			}
			hist[st.HostID] = list
			if len(list) < 2 {
				continue
			}
			first, last := list[0], list[len(list)-1]
			errs, reqs := last.errors-first.errors, last.requests-first.requests
			if errs < 0 || reqs < 0 { // counters were reset
				hist[st.HostID] = list[len(list)-1:]
				continue
			}
			if spikeHit(errs, reqs, minErrors, minPercent) {
				if !active[st.HostID] {
					active[st.HostID] = true
					h.notifier.Notify(notify.Event{Kind: models.NotifyErrorSpike, Key: fmt.Sprintf("spike:%d", st.HostID),
						Match: func(w models.NotifyWhen) bool { return spikeHit(errs, reqs, w.SpikeErrors, w.SpikePercent) },
						Title: "Server errors on " + st.HostName,
						Message: fmt.Sprintf("%s answered %d of %d requests with a server error (5xx) in the last %d minutes.",
							st.HostName, int(errs), int(reqs), int(last.at.Sub(first.at).Round(time.Minute).Minutes()))})
				}
			} else if errs == 0 || !spikeHit(errs*2, reqs, minErrors, minPercent) {
				// Clearly over (below half the threshold): the next spike notifies again.
				active[st.HostID] = false
			}
		}
	}
}

// spikeHit reports whether errs out of reqs passes both thresholds.
func spikeHit(errs, reqs float64, minErrors, minPercent int) bool {
	if errs < float64(minErrors) || reqs <= 0 {
		return false
	}
	return errs*100/reqs >= float64(minPercent)
}
