package portagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// The WebSocket connection type: CMDdy opens a WebSocket to the agent's port and logs in
// over SSH inside it, with the same keys and commands as over WireGuard. Each visitor's
// connection is an SSH channel the agent opens. SSH proves who both ends are, so the TLS
// certificate and the URL path don't matter and proxies in between can change them.

// How CMDdy reaches an agent (Config.Transport).
const (
	TransportWireGuard = "wireguard" // the default; "" in configs made before there was a choice
	TransportWebSocket = "websocket"
)

// forwardChannel is the type of the SSH channels that carry visitors' connections.
const forwardChannel = "forward@cmddy"

// forwardOpen is what a forwardChannel is opened with.
type forwardOpen struct{ VPort uint32 }

// directPrefix marks the TLS server name of CMDdy's own connections, so the agent's port
// can also be a forwarded HTTPS port.
const directPrefix = "cmddy-agent."

// DirectName is the TLS server name to use for an agent whose port also serves visitors.
func DirectName(host string) string {
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return directPrefix + "internal"
	}
	return directPrefix + strings.ToLower(host)
}

// agentIDLen is the length of an AgentID.
const agentIDLen = 32

// AgentID names an agent's tunnel by its SSH host key (PEM). CMDdy sends it first on a
// WebSocket, so an agent shared by several CMDdys knows which tunnel is meant.
func AgentID(hostKey string) (string, error) {
	k, err := ssh.ParsePrivateKey([]byte(hostKey))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(k.PublicKey().Marshal())
	return hex.EncodeToString(sum[:])[:agentIDLen], nil
}

// WebSocketURL is the address CMDdy connects to. path may be empty.
func WebSocketURL(host string, port int, path string) string {
	return "wss://" + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port)) + "/" + strings.TrimPrefix(path, "/")
}

// DialWebSocket connects to the tunnel id of the agent at u, through the HTTP proxy of the
// environment if there is one. serverName is the TLS server name ("" = the host of u).
func DialWebSocket(ctx context.Context, u, id, serverName string) (net.Conn, error) {
	if _, err := url.Parse(u); err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		// #nosec G402 -- the SSH login inside checks the agent's host key, whatever is in between.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: serverName, MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()
	//nolint:bodyclose // websocket.Dial closes or takes over the response body itself
	c, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}})
	if err != nil {
		return nil, err
	}
	nc := newWSConn(c)
	if _, err := io.WriteString(nc, id); err != nil {
		_ = nc.Close()
		return nil, err
	}
	return nc, nil
}

// wsConn is a WebSocket used as a byte stream. Close doesn't wait for the other end.
type wsConn struct {
	net.Conn
	ws *websocket.Conn
}

func newWSConn(c *websocket.Conn) net.Conn {
	return &wsConn{websocket.NetConn(context.Background(), c, websocket.MessageBinary), c}
}

func (c *wsConn) Close() error { return c.ws.CloseNow() }

// WebSocketServer is the agent's end: it answers WebSockets on any path, over TLS with a
// certificate made at start or, behind a proxy, over plain HTTP.
type WebSocketServer struct {
	ln  *ConnListener
	srv *http.Server
	tls *tls.Config
}

// NewWebSocketServer returns a server that passes each connection to serve with the tunnel
// it asks for. Connections come from Handle.
func NewWebSocketServer(serve func(id string, c net.Conn)) (*WebSocketServer, error) {
	cert, err := selfSigned()
	if err != nil {
		return nil, err
	}
	s := &WebSocketServer{ln: NewConnListener(), tls: &tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}}
	s.srv = &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0), // scanners fail handshakes all the time
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.NotFound(w, r)
				return
			}
			// Any origin: the SSH login decides who may connect.
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			nc := newWSConn(c)
			id := make([]byte, agentIDLen)
			_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(nc, id); err != nil {
				_ = nc.Close()
				return
			}
			_ = nc.SetReadDeadline(time.Time{})
			serve(string(id), nc)
		}),
	}
	go func() { _ = s.srv.Serve(s.ln) }()
	return s, nil
}

// Handle takes over a connection to the agent's port.
func (s *WebSocketServer) Handle(c net.Conn, isTLS bool) {
	if isTLS {
		c = tls.Server(c, s.tls)
	}
	s.ln.Push(c)
}

// Close stops taking connections.
func (s *WebSocketServer) Close() { _ = s.srv.Close() }

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "cmddy-port-agent"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(20, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

// ConnListener is a net.Listener for connections that arrive another way.
type ConnListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

// NewConnListener returns an open listener.
func NewConnListener() *ConnListener {
	return &ConnListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

// Push hands c to Accept, or closes it when the listener is closed.
func (l *ConnListener) Push(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.done:
		_ = c.Close()
	}
}

// Accept returns the next connection.
func (l *ConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close ends Accept.
func (l *ConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr returns an empty address.
func (l *ConnListener) Addr() net.Addr { return &net.TCPAddr{} }

// OpenForward opens a visitor's connection to CMDdy's port vport (the agent's end).
func OpenForward(conn ssh.Conn, vport int) (net.Conn, error) {
	ch, reqs, err := conn.OpenChannel(forwardChannel, ssh.Marshal(forwardOpen{uint32(vport)}))
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	return &channelConn{Channel: ch}, nil
}

// ServeForwards starts passing visitors' connections to the listener of their port, until
// client disconnects (CMDdy's end). Call it before asking for forwards.
func ServeForwards(client *ssh.Client, ports map[int]*ConnListener) {
	go serveForwards(client.HandleChannelOpen(forwardChannel), ports)
}

func serveForwards(chans <-chan ssh.NewChannel, ports map[int]*ConnListener) {
	for nc := range chans {
		var p forwardOpen
		_ = ssh.Unmarshal(nc.ExtraData(), &p)
		ln := ports[int(p.VPort)]
		if ln == nil {
			_ = nc.Reject(ssh.ConnectionFailed, "unknown port")
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(reqs)
		go ln.Push(&channelConn{Channel: ch})
	}
}

// channelConn is an SSH channel as a net.Conn. A read deadline that passes closes it.
type channelConn struct {
	ssh.Channel
	mu sync.Mutex
	t  *time.Timer
}

func (c *channelConn) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (c *channelConn) RemoteAddr() net.Addr { return &net.TCPAddr{} }

func (c *channelConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *channelConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.t != nil {
		c.t.Stop()
		c.t = nil
	}
	if !t.IsZero() {
		c.t = time.AfterFunc(time.Until(t), func() { _ = c.Close() })
	}
	return nil
}

func (c *channelConn) SetWriteDeadline(time.Time) error { return nil }

// headConn returns head, which was read from the connection before, first.
type headConn struct {
	net.Conn
	head []byte
}

func (c *headConn) Read(p []byte) (int, error) {
	if len(c.head) > 0 {
		n := copy(p, c.head)
		c.head = c.head[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
