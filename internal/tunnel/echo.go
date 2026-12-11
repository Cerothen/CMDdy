package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// The tunnel check never leaves the tunnel. Besides the forwarded ports, the client asks
// the SSH server for one more remote forward whose far end is a small echo service in
// CMDdy: with the built-in client a Unix socket on the server (echoSocketPath) where the
// server supports it, else the server's loopback (the tunnel check port, 37583 unless
// changed). The system clients always use the loopback port, since a refused socket
// forward would end their whole session.
// A check opens a connection on the server to that socket or port through the SSH
// connection (direct-streamlocal or direct-tcpip for the built-in client, an -L forward
// for the system client); the server hands it back
// down the tunnel as a forwarded connection, the echo service sends the bytes back, and
// they return the same way. So a check covers both directions of the tunnel and the
// server's port forwarding, and nothing is exposed to the internet.

const echoMagic = "CMDDYPING"

// echoSocketPath is the server-side Unix socket of the echo forward for this SSH user and
// check port. Only [A-Za-z0-9._-] is kept, so it is safe in a shell command.
func echoSocketPath(user string, port int) string {
	var b strings.Builder
	for _, r := range user {
		if r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return fmt.Sprintf("/tmp/cmddy-check-%s-%d.sock", b.String(), port)
}

// randomPort picks a port in 20000-60999 for the remote echo forward.
func randomPort() int {
	n, err := rand.Int(rand.Reader, big.NewInt(41000))
	if err != nil {
		return 20000 + int(time.Now().UnixNano()%41000)
	}
	return 20000 + int(n.Int64())
}

// serveEcho answers every connection by echoing up to 4 KB back.
func serveEcho(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			_, _ = io.Copy(c, io.LimitReader(c, 4096))
		}()
	}
}

// echoOnce sends a random payload over conn and waits for it to come back.
func echoOnce(conn net.Conn, t0 time.Time) (float64, error) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	nonce := make([]byte, 24)
	_, _ = rand.Read(nonce)
	msg := append([]byte(echoMagic), nonce...)
	if _, err := conn.Write(msg); err != nil {
		return msSince(t0), fmt.Errorf("sending the check: %w", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return msSince(t0), fmt.Errorf("no answer within 10 seconds")
		}
		return msSince(t0), fmt.Errorf("the check came back incomplete: %w", err)
	}
	if !bytes.Equal(got, msg) {
		return msSince(t0), fmt.Errorf("the check came back changed")
	}
	return msSince(t0), nil
}

func msSince(t0 time.Time) float64 { return float64(time.Since(t0).Microseconds()) / 1000 }

// dialWithTimeout runs dial with a deadline (ssh.Client.Dial has none of its own).
func dialWithTimeout(d time.Duration, dial func() (net.Conn, error)) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() { c, err := dial(); ch <- res{c, err} }()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-time.After(d):
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, fmt.Errorf("timed out after %s", d)
	}
}

// MainPorts returns Caddy's main HTTP and HTTPS ports (set by the handlers from the
// generator; 80 and 443 until then).
var MainPorts = func() (int, int) { return 80, 443 }

// caddyCheck sends a request Caddy rejects before any handler runs (so it isn't logged
// as a visit) and reports whether anything answered at this end.
func caddyCheck(conn net.Conn, localPort int) error {
	defer conn.Close()
	var err error
	hp, sp := MainPorts()
	switch localPort {
	case sp:
		_, err = conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
	case hp:
		_, err = conn.Write([]byte("X\r\n\r\n"))
	}
	if err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	if n > 0 {
		return nil
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return nil // a protocol where the client speaks first
	}
	return fmt.Errorf("nothing answers on local port %d (is Caddy running?)", localPort)
}

// checkTarget is where the Caddy check connects on the SSH server for a forward: the
// address the forward listens on, or the server's loopback for a wildcard bind.
func checkTarget(f models.TunnelForward) string {
	b := strings.Trim(strings.TrimSpace(f.RemoteBind), "[]")
	if b == "" || b == "0.0.0.0" || b == "::" || b == "*" || b == "localhost" {
		b = "127.0.0.1"
	}
	return net.JoinHostPort(b, strconv.Itoa(f.RemotePort))
}

// pickCheckForward chooses the forward the Caddy check uses: HTTPS, then HTTP.
func pickCheckForward(fs []models.TunnelForward) (models.TunnelForward, bool) {
	hp, sp := MainPorts()
	for _, want := range []int{sp, hp} {
		for _, f := range fs {
			if f.LocalPort == want {
				return f, true
			}
		}
	}
	return models.TunnelForward{}, false
}

// prober performs one tunnel check (echo) and, optionally, the Caddy check.
type prober struct {
	echo  func(ctx context.Context) (float64, error)
	caddy func(ctx context.Context) error // nil: no HTTP(S) forward to check
	port  int                             // remote echo port (for the log)
}

// errLocalDenied: the SSH server refuses connections opened from this side
// (AllowTcpForwarding remote), so round-trip checks can't run.
var errLocalDenied = errors.New("the SSH server does not allow connections opened from this side (AllowTcpForwarding is \"remote\")")

func deniedErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "prohibited") || strings.Contains(low, "rejected") || strings.Contains(low, "denied")
}

// freeLocalPort asks the OS for an unused loopback port.
func freeLocalPort() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return randomPort()
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
