package tunnel

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

type outageLog struct {
	mu      sync.Mutex
	audit   []string
	notices []string
}

func (l *outageLog) take() (a, n []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, n, l.audit, l.notices = l.audit, l.notices, nil, nil
	return a, n
}

func newOutageManager(t *testing.T) (*Manager, *outageLog) {
	t.Helper()
	old := downGrace
	downGrace = 50 * time.Millisecond
	t.Cleanup(func() { downGrace = old })
	m := New(t.TempDir())
	l := &outageLog{}
	m.Audit = func(action, details string) { l.mu.Lock(); l.audit = append(l.audit, action); l.mu.Unlock() }
	m.Notify = func(key, title, msg string) { l.mu.Lock(); l.notices = append(l.notices, key); l.mu.Unlock() }
	return m, l
}

func TestOutageAuditAndNotify(t *testing.T) {
	m, l := newOutageManager(t)
	s := models.TunnelSettings{Host: "vps.example.com", User: "tun", Port: 22}
	fwd := []string{"443 -> 443"}

	m.markUp(s, fwd)
	if a, n := l.take(); strings.Join(a, ",") != "tunnel_connected" || strings.Join(n, ",") != "connected" {
		t.Fatalf("first connect: audit %v, notices %v", a, n)
	}

	// A quick drop and reconnect is audited but not notified.
	m.markDown(s, "keep-alive missed")
	m.markUp(s, fwd)
	time.Sleep(120 * time.Millisecond)
	if a, n := l.take(); strings.Join(a, ",") != "tunnel_disconnected,tunnel_connected" || len(n) != 0 {
		t.Fatalf("quick reconnect: audit %v, notices %v", a, n)
	}

	// A lasting outage: retries are not audited one by one; "down" follows the grace time.
	m.markDown(s, "keep-alive missed")
	m.markDown(s, "connection refused")
	m.markDown(s, "connection refused")
	time.Sleep(120 * time.Millisecond)
	if a, n := l.take(); strings.Join(a, ",") != "tunnel_disconnected,tunnel_down" || strings.Join(n, ",") != "down" {
		t.Fatalf("outage: audit %v, notices %v", a, n)
	}
	m.markUp(s, fwd)
	if a, n := l.take(); strings.Join(a, ",") != "tunnel_connected" || strings.Join(n, ",") != "down:ok" {
		t.Fatalf("recovery: audit %v, notices %v", a, n)
	}
}

func TestOutageNeverConnectedAndTurnedOff(t *testing.T) {
	m, l := newOutageManager(t)
	s := models.TunnelSettings{Host: "vps.example.com", User: "tun", Port: 22}

	m.markDown(s, "authentication failed")
	time.Sleep(120 * time.Millisecond)
	if a, n := l.take(); strings.Join(a, ",") != "tunnel_connect_failed,tunnel_down" || strings.Join(n, ",") != "down" {
		t.Fatalf("never connected: audit %v, notices %v", a, n)
	}

	// Turning the tunnel off drops the outage: no late "down" notification.
	m.markDown(s, "authentication failed")
	m.setState(StateOff, "", "")
	m.markDown(s, "authentication failed")
	m.setState(StateOff, "", "")
	time.Sleep(120 * time.Millisecond)
	if _, n := l.take(); len(n) != 0 {
		t.Fatalf("notified after the tunnel was turned off: %v", n)
	}
}

func TestUserStopIsNotAnOutage(t *testing.T) {
	for _, r := range []string{"restart requested", "stopped", "host key saved"} {
		if !userStop(r) {
			t.Errorf("%q should not count as a failure", r)
		}
	}
	if userStop("the SSH client exited") {
		t.Error("a client exit is a failure")
	}
}
