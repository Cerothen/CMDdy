package tunnel

import (
	"bytes"
	"sync/atomic"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestCipherOrder(t *testing.T) {
	l, pref, why := cipherOrder("auto")
	if len(l) < 4 || l[0] != pref || why == "" {
		t.Fatalf("auto: %v %q %q", l, pref, why)
	}
	if hasAESHardware() && pref != "aes128-gcm@openssh.com" || !hasAESHardware() && pref != "chacha20-poly1305@openssh.com" {
		t.Fatalf("auto picked %q (aes hw %v)", pref, hasAESHardware())
	}
	l, pref, _ = cipherOrder("chacha20-poly1305@openssh.com")
	if l[0] != "chacha20-poly1305@openssh.com" || pref != l[0] {
		t.Fatalf("fixed: %v", l)
	}
	seen := map[string]bool{}
	for _, c := range l {
		if seen[c] {
			t.Fatalf("duplicate %q", c)
		}
		seen[c] = true
	}
	for _, c := range models.TunnelCiphers {
		if !seen[c] {
			t.Fatalf("%q missing from %v", c, l)
		}
	}
}

func TestLatencyWatch(t *testing.T) {
	var w latencyWatch
	for i := 0; i < 4; i++ {
		if w.observe(200, 100) != 0 {
			t.Fatal("alert too early")
		}
	}
	if w.observe(200, 100) != 1 || !w.alerting {
		t.Fatal("no alert after 5")
	}
	if w.observe(300, 100) != 0 {
		t.Fatal("repeat alert")
	}
	for i := 0; i < 4; i++ {
		w.observe(50, 100)
	}
	if w.observe(50, 100) != -1 || w.alerting {
		t.Fatal("no recovery after 5")
	}
	if w.observe(1e6, 0) != 0 {
		t.Fatal("off must not alert")
	}
}

func TestCountWriterAndPorts(t *testing.T) {
	m := New(t.TempDir())
	pc := m.counter(models.TunnelForward{RemoteBind: "0.0.0.0", RemotePort: 443, LocalPort: 443, Note: "HTTPS"})
	var buf bytes.Buffer
	_, _ = countWriter{&buf, &pc.in}.Write([]byte("hello"))
	pc.out.Add(7)
	pc.conns.Add(1)
	m.mu.Lock()
	ps := m.portStatusLocked([]models.TunnelForward{{RemotePort: 443}})
	m.mu.Unlock()
	if len(ps) != 1 || ps[0].BytesIn != 5 || ps[0].BytesOut != 7 || ps[0].Conns != 1 || ps[0].Note != "HTTPS" {
		t.Fatalf("%+v", ps)
	}
	var n atomic.Int64
	_, _ = countWriter{&buf, &n}.Write(make([]byte, 100))
	if n.Load() != 100 {
		t.Fatal(n.Load())
	}
}
