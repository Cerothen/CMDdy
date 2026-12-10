// Package ws pushes JSON to the browser over a WebSocket. The protocol itself is
// github.com/coder/websocket; this package adds CMDdy's origin check and a small
// write-only connection: client pings and close frames are answered, and a client
// that sends a data message is disconnected.
package ws

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// writeTimeout bounds every write and ping, so a stalled client can't hold a handler.
const writeTimeout = 10 * time.Second

// Conn is an upgraded connection.
type Conn struct {
	c    *websocket.Conn
	done context.Context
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

// Upgrade completes the handshake. On failure the error response has already been
// written to w.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return nil, err
	}
	done, cancel := context.WithCancel(context.Background())
	go func() {
		defer cancel()
		// Reading answers pings and close frames. The socket is push-only, so a data
		// message drops the connection at once. (websocket.CloseRead would send a close
		// frame and wait for the reply first, which ties the handler up for seconds.)
		if _, _, err := c.Reader(done); err == nil {
			_ = c.CloseNow()
		}
	}()
	return &Conn{c: c, done: done}, nil
}

// Done is closed when the client goes away.
func (c *Conn) Done() <-chan struct{} { return c.done.Done() }

// Close sends a close frame and closes the connection. Calling it again does nothing.
func (c *Conn) Close() { _ = c.c.Close(websocket.StatusNormalClosure, "") }

// WriteText sends one text message.
func (c *Conn) WriteText(b []byte) error {
	ctx, cancel := context.WithTimeout(c.done, writeTimeout)
	defer cancel()
	return c.c.Write(ctx, websocket.MessageText, b)
}

// Ping checks the client is still there (and keeps proxies from closing an idle
// connection): it fails if no pong arrives in time.
func (c *Conn) Ping() error {
	ctx, cancel := context.WithTimeout(c.done, writeTimeout)
	defer cancel()
	return c.c.Ping(ctx)
}
