package ws

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
		"no upgrade":  func(r *http.Request) { r.Header.Del("Upgrade") },
		"no conn":     func(r *http.Request) { r.Header.Set("Connection", "keep-alive") },
		"bad version": func(r *http.Request) { r.Header.Set("Sec-WebSocket-Version", "8") },
		"no key":      func(r *http.Request) { r.Header.Del("Sec-WebSocket-Key") },
		"no hijack":   func(*http.Request) {}, // httptest.ResponseRecorder can't hijack
	}
	for name, m := range mods {
		r := base()
		m(r)
		if _, err := Upgrade(httptest.NewRecorder(), r); err == nil {
			t.Errorf("%s: Upgrade succeeded", name)
		}
	}
}

// dial upgrades a connection to a test server whose handler hands the Conn to got.
func dial(t *testing.T, got chan<- *Conn) (net.Conn, *bufio.Reader) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		got <- c
	}))
	t.Cleanup(srv.Close)
	nc, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	_, _ = io.WriteString(nc, "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "+key+"\r\n\r\n")
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum([]byte(key + magic))
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		t.Fatalf("handshake: %d %v", resp.StatusCode, resp.Header)
	}
	_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
	return nc, br
}

func clientFrame(op byte, p []byte) []byte {
	mask := []byte{1, 2, 3, 4}
	f := []byte{0x80 | op, 0x80 | byte(len(p))}
	f = append(f, mask...)
	for i, b := range p {
		f = append(f, b^mask[i%4])
	}
	return f
}

func readFrame(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil {
		t.Fatal(err)
	}
	n := int(h[1] & 0x7f)
	switch n {
	case 126:
		b := make([]byte, 2)
		_, _ = io.ReadFull(br, b)
		n = int(b[0])<<8 | int(b[1])
	case 127:
		b := make([]byte, 8)
		_, _ = io.ReadFull(br, b)
		n = 0
		for _, x := range b {
			n = n<<8 | int(x)
		}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(br, p); err != nil {
		t.Fatal(err)
	}
	return h[0] & 0x0f, p
}

func TestWriteTextPingAndClose(t *testing.T) {
	got := make(chan *Conn, 1)
	nc, br := dial(t, got)
	c := <-got

	for _, size := range []int{5, 300, 70000} {
		msg := []byte(strings.Repeat("x", size))
		if err := c.WriteText(msg); err != nil {
			t.Fatal(err)
		}
		op, p := readFrame(t, br)
		if op != 0x1 || len(p) != size {
			t.Fatalf("text frame: op=%x len=%d want %d", op, len(p), size)
		}
	}
	if err := c.Ping(); err != nil {
		t.Fatal(err)
	}
	if op, _ := readFrame(t, br); op != 0x9 {
		t.Fatalf("ping op=%x", op)
	}
	// Client ping gets a pong with the same payload.
	_, _ = nc.Write(clientFrame(0x9, []byte("hi")))
	if op, p := readFrame(t, br); op != 0xA || string(p) != "hi" {
		t.Fatalf("pong op=%x p=%q", op, p)
	}
	// Client close is echoed and the connection ends.
	_, _ = nc.Write(clientFrame(0x8, []byte{0x03, 0xe8}))
	if op, _ := readFrame(t, br); op != 0x8 {
		t.Fatalf("close op=%x", op)
	}
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done not closed after client close")
	}
	// The handler's deferred Close must not send a second close frame.
	c.Close()
	if err := c.WriteText([]byte("late")); err == nil {
		t.Fatal("write after close succeeded")
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("frame sent after the close handshake")
	}
}

func TestServerClose(t *testing.T) {
	got := make(chan *Conn, 1)
	_, br := dial(t, got)
	c := <-got
	c.Close()
	c.Close() // idempotent
	if op, p := readFrame(t, br); op != 0x8 || len(p) != 2 {
		t.Fatalf("close frame op=%x p=%v", op, p)
	}
	<-c.Done()
}

// Security: unmasked or oversized client frames drop the connection instead of
// being buffered.
func TestRejectsBadFrames(t *testing.T) {
	frames := map[string][]byte{
		"unmasked":  {0x81, 0x02, 'h', 'i'},
		"oversize":  {0x81, 0x80 | 127, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff, 1, 2, 3, 4},
		"truncated": {0x81},
	}
	for name, f := range frames {
		t.Run(name, func(t *testing.T) {
			got := make(chan *Conn, 1)
			nc, _ := dial(t, got)
			c := <-got
			_, _ = nc.Write(f)
			if name == "truncated" {
				nc.Close()
			}
			select {
			case <-c.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("connection kept open")
			}
		})
	}
}
