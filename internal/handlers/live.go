package handlers

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/ws"
)

// Live traffic: one sampler reads Caddy's metrics every second while someone watches,
// and pushes each sample to every open dashboard over a WebSocket.

type liveSample struct {
	T        int64   `json:"t"` // unix ms
	RPS      float64 `json:"rps"`
	InFlight float64 `json:"in_flight"`
	Conns    float64 `json:"conns"`
	RxBps    float64 `json:"rx_bps"`
	TxBps    float64 `json:"tx_bps"`
	Up       bool    `json:"up"` // metrics could be read
}

type liveHub struct {
	mu      sync.Mutex
	subs    map[chan []byte]struct{}
	history []liveSample
	running bool
}

const liveHistory = 300 // seconds kept for new viewers

func (h *Handler) liveRun() {
	hub := &h.live
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var prevReq, prevRx, prevTx float64
	var prevT time.Time
	for range tick.C {
		hub.mu.Lock()
		if len(hub.subs) == 0 {
			hub.running = false
			hub.mu.Unlock()
			return
		}
		hub.mu.Unlock()
		now := time.Now()
		s := liveSample{T: now.UnixMilli()}
		if m, err := h.metrics.FetchFresh(); err == nil && m != nil {
			s.Up, s.InFlight, s.Conns = true, m.InFlightRequests, m.ActiveConnections
			if !prevT.IsZero() {
				dt := now.Sub(prevT).Seconds()
				rate := func(cur, prev float64) float64 {
					if cur < prev || dt <= 0 { // counters reset (Caddy restarted)
						return 0
					}
					return (cur - prev) / dt
				}
				s.RPS, s.RxBps, s.TxBps = rate(m.TotalRequests, prevReq), rate(m.TotalBytesRead, prevRx), rate(m.TotalBytesWritten, prevTx)
			}
			prevReq, prevRx, prevTx, prevT = m.TotalRequests, m.TotalBytesRead, m.TotalBytesWritten, now
		} else {
			prevT = time.Time{}
		}
		b, _ := json.Marshal(map[string]interface{}{"sample": s})
		hub.mu.Lock()
		hub.history = append(hub.history, s)
		if len(hub.history) > liveHistory {
			hub.history = hub.history[len(hub.history)-liveHistory:]
		}
		for ch := range hub.subs {
			select {
			case ch <- b:
			default: // a slow viewer skips a sample
			}
		}
		hub.mu.Unlock()
	}
}

func (h *Handler) handleLiveStats(w http.ResponseWriter, r *http.Request) {
	if !ws.SameOrigin(r) {
		middleware.ErrorResponse(w, http.StatusForbidden, "request from another site refused")
		return
	}
	conn, err := ws.Upgrade(w, r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	defer conn.Close()
	hub := &h.live
	ch := make(chan []byte, 8)
	hub.mu.Lock()
	if hub.subs == nil {
		hub.subs = map[chan []byte]struct{}{}
	}
	if len(hub.subs) >= 50 {
		hub.mu.Unlock()
		return
	}
	hub.subs[ch] = struct{}{}
	// Samples older than the history window (from an earlier viewing) are stale.
	if len(hub.history) > 0 && time.Since(time.UnixMilli(hub.history[len(hub.history)-1].T)) > 5*time.Second {
		hub.history = nil
	}
	hist, _ := json.Marshal(map[string]interface{}{"history": hub.history})
	if !hub.running {
		hub.running = true
		go h.liveRun()
	}
	hub.mu.Unlock()
	defer func() {
		hub.mu.Lock()
		delete(hub.subs, ch)
		hub.mu.Unlock()
	}()
	if conn.WriteText(hist) != nil {
		return
	}
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	// Sessions can end while the socket is open: recheck now and then.
	recheck := time.NewTicker(time.Minute)
	defer recheck.Stop()
	cookie, _ := r.Cookie("cmddy_session")
	for {
		select {
		case <-conn.Done():
			return
		case b := <-ch:
			if conn.WriteText(b) != nil {
				return
			}
		case <-ping.C:
			if conn.Ping() != nil {
				return
			}
		case <-recheck.C:
			if cookie == nil {
				continue
			}
			if _, err := h.auth.ValidateSession(cookie.Value); err != nil {
				return
			}
		}
	}
}
