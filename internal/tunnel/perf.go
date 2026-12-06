package tunnel

import (
	"io"
	"runtime"
	"sort"
	"sync/atomic"
	"time"

	"golang.org/x/sys/cpu"

	"github.com/Cerothen/CMDdy/internal/models"
)

// ---------- cipher choice ----------

// hasAESHardware reports whether this CPU has AES instructions (and carry-less multiply
// for GCM), so AES-GCM is faster than ChaCha20-Poly1305.
func hasAESHardware() bool {
	switch runtime.GOARCH {
	case "amd64", "386":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	}
	return false
}

// cipherOrder returns the ciphers to offer, preferred first. The SSH client's order
// decides which one is used when the server supports several.
func cipherOrder(choice string) (list []string, preferred string, why string) {
	if choice == "" || choice == "auto" {
		if hasAESHardware() {
			choice, why = "aes128-gcm@openssh.com", "auto: this CPU has AES instructions"
		} else {
			choice, why = "chacha20-poly1305@openssh.com", "auto: this CPU has no AES instructions"
		}
	} else {
		why = "chosen in the settings"
	}
	list = []string{choice}
	for _, c := range []string{"aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes256-ctr"} {
		if c != choice {
			list = append(list, c)
		}
	}
	return list, choice, why
}

// ---------- traffic per forwarded port ----------

// portCounter counts one forward's traffic since CMDdy started.
type portCounter struct {
	bind   string
	port   int
	local  int
	note   string
	conns  atomic.Int64
	active atomic.Int64
	in     atomic.Int64 // visitors → Caddy
	out    atomic.Int64 // Caddy → visitors

	// sampler state (under Manager.mu)
	sentConns, sentIn, sentOut int64
	lastIn, lastOut            int64
	rateIn, rateOut            float64
}

// PortStatus is one forward's traffic for the UI.
type PortStatus struct {
	RemoteBind string  `json:"remote_bind"`
	RemotePort int     `json:"remote_port"`
	LocalPort  int     `json:"local_port"`
	Note       string  `json:"note"`
	Conns      int64   `json:"conns"`
	Active     int64   `json:"active"`
	BytesIn    int64   `json:"bytes_in"`
	BytesOut   int64   `json:"bytes_out"`
	RateIn     float64 `json:"rate_in"`  // bytes per second, last few seconds
	RateOut    float64 `json:"rate_out"` // bytes per second, last few seconds
}

// counter returns (making it if needed) the counter of a forward.
func (m *Manager) counter(f models.TunnelForward) *portCounter {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ports == nil {
		m.ports = map[int]*portCounter{}
	}
	pc := m.ports[f.RemotePort]
	if pc == nil {
		pc = &portCounter{port: f.RemotePort}
		m.ports[f.RemotePort] = pc
	}
	pc.bind, pc.local, pc.note = orAll(f.RemoteBind), f.LocalPort, f.Note
	return pc
}

// countWriter adds every byte written to n (so long connections show up while open).
type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(p []byte) (int, error) {
	k, err := c.w.Write(p)
	c.n.Add(int64(k))
	return k, err
}

// StatsSink keeps the tunnel's long-term history (see hoststats).
type StatsSink interface {
	TunnelTraffic(port int, conns, in, out int64)
	TunnelCheck(ok bool, ms float64)
	TunnelState(upSec, downSec int64)
}

// sampler hands the counters to the history every few seconds, works out current
// rates, records connected/disconnected time, and watches latency for alerts.
func (m *Manager) sampler(stop <-chan struct{}) {
	const every = 5 * time.Second
	t := time.NewTicker(every)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		now := time.Now()
		secs := now.Sub(last).Seconds()
		last = now
		type delta struct {
			port           int
			conns, in, out int64
		}
		var ds []delta
		m.mu.Lock()
		var rin, rout float64
		for _, pc := range m.ports {
			c, in, out := pc.conns.Load(), pc.in.Load(), pc.out.Load()
			if d := (delta{pc.port, c - pc.sentConns, in - pc.sentIn, out - pc.sentOut}); d.conns != 0 || d.in != 0 || d.out != 0 {
				ds = append(ds, d)
			}
			pc.sentConns, pc.sentIn, pc.sentOut = c, in, out
			if secs > 0 {
				pc.rateIn = float64(in-pc.lastIn) / secs
				pc.rateOut = float64(out-pc.lastOut) / secs
			}
			pc.lastIn, pc.lastOut = in, out
			rin += pc.rateIn
			rout += pc.rateOut
		}
		m.st.RateIn, m.st.RateOut = rin, rout
		state := m.st.State
		m.mu.Unlock()
		if m.Sink == nil {
			continue
		}
		for _, d := range ds {
			m.Sink.TunnelTraffic(d.port, d.conns, d.in, d.out)
		}
		if m.Settings != nil && m.Settings().Enabled {
			sec := int64(secs + 0.5)
			if state == StateConnected {
				m.Sink.TunnelState(sec, 0)
			} else {
				m.Sink.TunnelState(0, sec)
			}
		}
	}
}

// portStatus lists the counters for the UI, in the order of the settings.
func (m *Manager) portStatusLocked(fs []models.TunnelForward) []PortStatus {
	var out []PortStatus
	seen := map[int]bool{}
	add := func(pc *portCounter) {
		out = append(out, PortStatus{RemoteBind: pc.bind, RemotePort: pc.port, LocalPort: pc.local, Note: pc.note,
			Conns: pc.conns.Load(), Active: pc.active.Load(), BytesIn: pc.in.Load(), BytesOut: pc.out.Load(), RateIn: pc.rateIn, RateOut: pc.rateOut})
		seen[pc.port] = true
	}
	for _, f := range fs {
		if pc := m.ports[f.RemotePort]; pc != nil && !seen[f.RemotePort] {
			add(pc)
		}
	}
	var rest []int
	for p := range m.ports {
		if !seen[p] {
			rest = append(rest, p)
		}
	}
	sort.Ints(rest)
	for _, p := range rest {
		add(m.ports[p])
	}
	return out
}

// ---------- latency alert ----------

// latencyWatch tracks the recent round trips and reports when they cross the alert
// threshold (5 checks in a row above it) and when they recover (5 in a row below).
type latencyWatch struct {
	above, below int
	alerting     bool
}

// observe returns +1 when an alert should be sent, -1 for "back to normal", 0 otherwise.
func (w *latencyWatch) observe(ms float64, limit int) int {
	if limit <= 0 {
		w.above, w.below = 0, 0
		if w.alerting {
			w.alerting = false
		}
		return 0
	}
	if ms > float64(limit) {
		w.above++
		w.below = 0
	} else {
		w.below++
		w.above = 0
	}
	switch {
	case !w.alerting && w.above >= 5:
		w.alerting = true
		return 1
	case w.alerting && w.below >= 5:
		w.alerting = false
		return -1
	}
	return 0
}
