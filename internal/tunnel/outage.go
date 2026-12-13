package tunnel

import (
	"fmt"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// downGrace is how long the tunnel must stay down before the "down" notification is sent,
// so a quick reconnect after a dropped connection stays quiet.
var downGrace = time.Minute

// outage tracks one stretch of time the tunnel is not connected while it is on.
type outage struct {
	since  time.Time // zero = not down
	fails  int       // connection attempts that failed (or ended) since
	reason string    // the last one's reason
	sent   bool      // the "down" notification went out
	timer  *time.Timer
	up     bool // connected now
	everUp bool // connected at least once since the tunnel was turned on
}

// userStop reports whether a connection ended because CMDdy or the user asked it to.
func userStop(r string) bool {
	return r == "restart requested" || r == "stopped" || r == "host key saved"
}

// markUp records a connection: one audit entry, and a notification when it is the first
// connection or ends an outage that was notified.
func (m *Manager) markUp(s models.TunnelSettings, fwd []string) {
	m.mu.Lock()
	o := &m.out
	since, fails, sent, first := o.since, o.fails, o.sent, !o.everUp
	if o.timer != nil {
		o.timer.Stop()
	}
	o.since, o.fails, o.reason, o.sent, o.timer = time.Time{}, 0, "", false, nil
	o.up, o.everUp = true, true
	m.mu.Unlock()

	target := fmt.Sprintf("%s@%s:%d", s.User, s.Host, s.Port)
	if since.IsZero() {
		m.audit("tunnel_connected", fmt.Sprintf("SSH tunnel connected to %s; forwarding %s", target, strings.Join(fwd, ", ")))
	} else {
		m.audit("tunnel_connected", fmt.Sprintf("SSH tunnel reconnected to %s after %s (%s)", target, roundDur(time.Since(since)), attempts(fails)))
	}
	switch {
	case sent:
		m.notify("down:ok", "SSH tunnel back up", fmt.Sprintf("The SSH tunnel to %s is connected again after %s down. Forwarding %s.", s.Host, roundDur(time.Since(since)), strings.Join(fwd, ", ")))
	case first:
		m.notify("connected", "SSH tunnel connected", "Forwarding "+strings.Join(fwd, ", "))
	}
}

// markDown records a connection that ended or an attempt that failed. Only the first one
// of an outage is audited; the "down" notification follows once it lasts downGrace.
func (m *Manager) markDown(s models.TunnelSettings, reason string) {
	m.mu.Lock()
	o := &m.out
	o.fails++
	o.reason = reason
	first := o.since.IsZero()
	wasUp := o.up
	o.up = false
	if first {
		o.since = time.Now()
		since := o.since
		o.timer = time.AfterFunc(downGrace, func() { m.downAlert(s, since) })
	}
	m.mu.Unlock()
	if !first {
		return
	}
	target := fmt.Sprintf("%s@%s:%d", s.User, s.Host, s.Port)
	if wasUp {
		m.audit("tunnel_disconnected", fmt.Sprintf("SSH tunnel to %s disconnected: %s; reconnecting", target, reason))
	} else {
		m.audit("tunnel_connect_failed", fmt.Sprintf("SSH tunnel could not connect to %s: %s; retrying", target, reason))
	}
}

// downAlert sends the "down" notification when the outage that started at since still lasts.
func (m *Manager) downAlert(s models.TunnelSettings, since time.Time) {
	m.mu.Lock()
	o := &m.out
	if o.since != since || o.sent || o.up {
		m.mu.Unlock()
		return
	}
	o.sent = true
	fails, reason, everUp := o.fails, o.reason, o.everUp
	m.mu.Unlock()

	d := roundDur(time.Since(since))
	m.audit("tunnel_down", fmt.Sprintf("SSH tunnel to %s has been down for %s (%s; last: %s)", s.Host, d, attempts(fails), reason))
	what := "dropped and has not reconnected"
	if !everUp {
		what = "has not connected"
	}
	m.notify("down", "SSH tunnel down", fmt.Sprintf("The SSH tunnel to %s %s for %s (%s; last error: %s). CMDdy keeps retrying.", s.Host, what, d, attempts(fails), reason))
}

// clearOutageLocked forgets the outage when the tunnel is turned off or CMDdy stops.
func (m *Manager) clearOutageLocked() {
	if m.out.timer != nil {
		m.out.timer.Stop()
	}
	m.out = outage{}
}

func attempts(n int) string {
	if n == 1 {
		return "1 failed attempt"
	}
	return fmt.Sprintf("%d failed attempts", n)
}

// roundDur is a short duration for messages ("45s", "3m", "2h5m").
func roundDur(d time.Duration) string {
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	return strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
}

func (m *Manager) audit(action, details string) {
	if m.Audit != nil {
		m.Audit(action, details)
	}
}
