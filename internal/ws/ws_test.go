package ws

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestSameOrigin(t *testing.T) {
	cases := []struct {
		host, origin string
		want         bool
	}{
		{"cmddy.local:8443", "https://cmddy.local:8443", true},
		{"CMDdy.Local", "https://cmddy.local", true},
		{"cmddy.local", "", false},
		{"cmddy.local", "https://evil.example", false},
		{"cmddy.local", "https://cmddy.local.evil.example", false},
		{"cmddy.local:8443", "https://cmddy.local:9443", false},
		{"cmddy.local", "null", false},
		{"cmddy.local", "://bad", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/ws", nil)
		r.Host = c.host
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if got := SameOrigin(r); got != c.want {
			t.Errorf("SameOrigin(host=%q, origin=%q) = %v, want %v", c.host, c.origin, got, c.want)
		}
	}
}

func TestUpgradeRejects(t *testing.T) {
	base := func() *http.Request {
		r := httptest.NewRequest("GET", "/ws", nil)
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Connection", "keep-alive, Upgrade")
		r.Header.Set("Sec-WebSocket-Version", "13")
		r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		return r
	}
	mods := map[string]func(*http.Request){
		"no upgrade":   func(r *http.Request) { r.Header.Del("Upgrade") },
		"no conn":      func(r *http.Request) { r.Header.Set("Connection", "keep-alive") },
		"bad version":  func(r *http.Request) { r.Header.Set("Sec-WebSocket-Version", "8") },
		"no key":       func(r *http.Request) { r.Header.Del("Sec-WebSocket-Key") },
		"cross origin": func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"no hijack":    func(*http.Request) {}, // httptest.ResponseRecorder can't hijack
	}
	for name, m := range mods {
		r := base()
		m(r)
		rec := httptest.NewRecorder()
		if _, err := Upgrade(rec, r); err == nil {
			t.Errorf("%s: Upgrade succeeded", name)
		}
		if rec.Code < 400 {
			t.Errorf("%s: status %d, want an error status", name, rec.Code)
		}
	}
}

// serve starts a test server whose handler hands the upgraded Conn to the caller.
func serve(t *testing.T) (string, <-chan *Conn) {
	t.Helper()
	got := make(chan *Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r)
		if err != nil {
			return
		}
		got <- c
		<-c.Done()
	}))
	t.Cleanup(srv.Close)
	return srv.URL, got
}

func dial(t *testing.T) (*websocket.Conn, *Conn) {
	t.Helper()
	u, got := serve(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(u, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.CloseNow() })
	return cc, <-got
}

func waitDone(t *testing.T, c *Conn) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("connection kept open")
	}
}

func TestWriteTextPingAndClose(t *testing.T) {
	cc, c := dial(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc.SetReadLimit(1 << 20)
	// The client must keep reading for pongs and the close frame to be handled.
	msgs := make(chan string, 4)
	go func() {
		for {
			typ, p, err := cc.Read(ctx)
			if err != nil {
				close(msgs)
				return
			}
			if typ == websocket.MessageText {
				msgs <- string(p)
			}
		}
	}()
	for _, size := range []int{5, 300, 70000} {
		if err := c.WriteText([]byte(strings.Repeat("x", size))); err != nil {
			t.Fatal(err)
		}
		if m := <-msgs; len(m) != size {
			t.Fatalf("got %d bytes, want %d", len(m), size)
		}
	}
	if err := c.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if err := cc.Ping(ctx); err != nil {
		t.Fatalf("client ping not answered: %v", err)
	}
	_ = cc.Close(websocket.StatusNormalClosure, "")
	waitDone(t, c)
	c.Close() // the handler's deferred Close must be harmless
	if err := c.WriteText([]byte("late")); err == nil {
		t.Fatal("write after close succeeded")
	}
}

func TestServerClose(t *testing.T) {
	cc, c := dial(t)
	go func() { _, _, _ = cc.Read(context.Background()) }()
	c.Close()
	c.Close() // idempotent
	waitDone(t, c)
}

// Security: a client that sends data (the socket is push-only) is disconnected.
func TestDataMessageDisconnects(t *testing.T) {
	cc, c := dial(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _, _, _ = cc.Read(ctx) }()
	_ = cc.Write(ctx, websocket.MessageText, []byte("hi"))
	waitDone(t, c)
}

// Security: unmasked or truncated client frames drop the connection.
func TestRejectsBadFrames(t *testing.T) {
	frames := map[string][]byte{
		"unmasked":  {0x81, 0x02, 'h', 'i'},
		"oversize":  {0x81, 0x80 | 127, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff, 1, 2, 3, 4},
		"truncated": {0x81},
	}
	for name, f := range frames {
		t.Run(name, func(t *testing.T) {
			u, got := serve(t)
			nc, err := net.Dial("tcp", strings.TrimPrefix(u, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer nc.Close()
			_, _ = io.WriteString(nc, "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
			resp, err := http.ReadResponse(bufio.NewReader(nc), nil)
			if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("handshake: %v %v", resp, err)
			}
			c := <-got
			_, _ = nc.Write(f)
			if name == "truncated" {
				nc.Close()
			}
			waitDone(t, c)
		})
	}
}
