// Package ws is a small server-side WebSocket (RFC 6455) for pushing JSON to the
// browser. It answers pings and close frames and drops anything else the client sends.
package ws

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Conn is an upgraded connection.
type Conn struct {
	c      net.Conn
	rw     *bufio.ReadWriter
	mu     sync.Mutex
	closed chan struct{}
	once   sync.Once
	// sentClose is set once a close frame went out: a second one makes browsers
	// log "Close received after close". Guarded by mu.
	sentClose bool
}

// SameOrigin reports whether the browser's Origin matches the requested host
// (WebSocket requests aren't covered by CORS, so this stops other sites).
func SameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return false
	}
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// Upgrade completes the handshake.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !headerHas(r.Header.Get("Connection"), "upgrade") {
		return nil, errors.New("not a WebSocket request")
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, errors.New("unsupported WebSocket version")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("connection can't be upgraded")
	}
	c, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(key + magic))
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
	if err := rw.Flush(); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	conn := &Conn{c: c, rw: rw, closed: make(chan struct{})}
	go conn.readLoop()
	return conn, nil
}

func headerHas(v, token string) bool {
	for _, p := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(p), token) {
			return true
		}
	}
	return false
}

// Done is closed when the client goes away.
func (c *Conn) Done() <-chan struct{} { return c.closed }

func (c *Conn) shut() {
	c.once.Do(func() {
		close(c.closed)
		c.c.Close()
	})
}

// Close sends a close frame and closes the connection.
func (c *Conn) Close() {
	_ = c.writeFrame(0x8, []byte{0x03, 0xe8})
	c.shut()
}

func (c *Conn) readLoop() {
	defer c.shut()
	hdr := make([]byte, 2)
	for {
		_ = c.c.SetReadDeadline(time.Now().Add(90 * time.Second))
		if _, err := io.ReadFull(c.rw, hdr); err != nil {
			return
		}
		op := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		n := uint64(hdr[1] & 0x7f)
		switch n {
		case 126:
			b := make([]byte, 2)
			if _, err := io.ReadFull(c.rw, b); err != nil {
				return
			}
			n = uint64(binary.BigEndian.Uint16(b))
		case 127:
			b := make([]byte, 8)
			if _, err := io.ReadFull(c.rw, b); err != nil {
				return
			}
			n = binary.BigEndian.Uint64(b)
		}
		if !masked || n > 64<<10 {
			return // clients must mask; nothing large is expected
		}
		mask := make([]byte, 4)
		if _, err := io.ReadFull(c.rw, mask); err != nil {
			return
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(c.rw, payload); err != nil {
			return
		}
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
		switch op {
		case 0x8: // close
			_ = c.writeFrame(0x8, payload)
			return
		case 0x9: // ping
			_ = c.writeFrame(0xA, payload)
		}
	}
}

func (c *Conn) writeFrame(op byte, p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sentClose {
		return net.ErrClosed
	}
	if op == 0x8 {
		c.sentClose = true
	}
	_ = c.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	h := []byte{0x80 | op}
	switch n := len(p); {
	case n < 126:
		h = append(h, byte(n))
	case n < 1<<16:
		h = append(h, 126, byte(n>>8), byte(n))
	default:
		h = append(h, 127)
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	if _, err := c.rw.Write(h); err != nil {
		return err
	}
	if _, err := c.rw.Write(p); err != nil {
		return err
	}
	return c.rw.Flush()
}

// WriteText sends one text message.
func (c *Conn) WriteText(b []byte) error { return c.writeFrame(0x1, b) }

// Ping keeps proxies from closing an idle connection.
func (c *Conn) Ping() error { return c.writeFrame(0x9, nil) }
