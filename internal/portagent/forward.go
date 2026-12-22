package portagent

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// UDPIdle is how long a UDP flow without packets is kept.
const UDPIdle = 2 * time.Minute

// Pipe copies both ways between a and b until both directions end, then closes both.
func Pipe(a, b net.Conn) (aToB, bToA int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn, n *int64) {
		defer wg.Done()
		*n, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go cp(b, a, &aToB)
	go cp(a, b, &bToA)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
	return
}

// Client is one CMDdy on an agent: its tunnel and the ports it asked for.
type Client struct {
	// Dial opens a connection to CMDdy for a visitor of fw.
	Dial func(ctx context.Context, fw Forward) (net.Conn, error)
	// Order decides who gets a port or hostname two instances ask for (lowest first).
	Order int
	// AllowHosts limits the hostnames this CMDdy may serve (empty = any).
	AllowHosts []string

	mu     sync.Mutex
	conns  map[io.Closer]struct{} // nil while the client has no forwards
	fwds   []Forward
	status []ForwardStatus
}

func (c *Client) track(x io.Closer) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conns == nil {
		_ = x.Close()
		return false
	}
	c.conns[x] = struct{}{}
	return true
}

func (c *Client) untrack(x io.Closer) {
	c.mu.Lock()
	delete(c.conns, x)
	c.mu.Unlock()
}

// Forwarder opens the agent's public ports and sends what arrives through the tunnel of
// the CMDdy it is for. TCP connections start with a PROXY header carrying the visitor's
// address. A port has one owner, or is shared by hostname (Forward.ByHost).
type Forwarder struct {
	Logf func(string, ...any)

	mu      sync.Mutex
	clients []*Client
	ports   map[string]*publicPort
	own     string // key in ports of the agent's own port ("" = none)
}

// publicPort is an open port and who its traffic goes to.
type publicPort struct {
	closer io.Closer
	cancel context.CancelFunc
	routes atomic.Pointer[routes]
	// own takes the connections for the agent itself (nil on other ports).
	own func(c net.Conn, isTLS bool)
}

// claim is one CMDdy's request for a port.
type claim struct {
	c  *Client
	fw Forward
	st *ForwardStatus
}

// routes are the owners of a port: one CMDdy for everything (raw), or one per hostname.
type routes struct {
	raw   *claim
	hosts map[string]*claim
	other *claim // unmatched traffic
}

func (r *routes) lookup(host string) *claim {
	for _, p := range hostPatterns(host) {
		if cl := r.hosts[p]; cl != nil {
			return cl
		}
	}
	return r.other
}

func (f *Forwarder) logf(format string, a ...any) {
	if f.Logf != nil {
		f.Logf(format, a...)
	}
}

// ListenAddr is the address a forward binds on the agent's host.
func ListenAddr(bind string, port int) string {
	bind = strings.Trim(strings.TrimSpace(bind), "[]")
	if bind == "0.0.0.0" || bind == "*" {
		bind = ""
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
}

// Set replaces the forwards of c and reports each one's result. Ports that stay keep
// their connections; hostnames can change while a port is open.
func (f *Forwarder) Set(c *Client, fwds []Forward) []ForwardStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	c.mu.Lock()
	if c.conns == nil {
		c.conns = map[io.Closer]struct{}{}
		f.clients = append(f.clients, c)
	}
	c.fwds = fwds
	c.mu.Unlock()
	f.rebuild()
	return f.statusLocked(c)
}

// Drop closes the ports only c uses and all of its connections.
func (f *Forwarder) Drop(c *Client) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropLocked(c)
	f.rebuild()
}

func (f *Forwarder) dropLocked(c *Client) {
	f.clients = slices.DeleteFunc(f.clients, func(x *Client) bool { return x == c })
	c.mu.Lock()
	conns := c.conns
	c.conns, c.fwds, c.status = nil, nil, nil
	c.mu.Unlock()
	for x := range conns {
		_ = x.Close()
	}
}

// Update changes c's place and limits (the config file was edited).
func (f *Forwarder) Update(c *Client, order int, allow []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c.Order, c.AllowHosts = order, allow
	f.rebuild()
}

// Status returns the current result of c's forwards; other instances connecting or
// leaving can change it.
func (f *Forwarder) Status(c *Client) []ForwardStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.statusLocked(c)
}

func (f *Forwarder) statusLocked(c *Client) []ForwardStatus {
	return append([]ForwardStatus{}, c.status...)
}

// Own opens TCP port port for the agent itself. The port can be forwarded as well, if what
// arrives there is TLS or HTTP: handle gets the connections with CMDdy's own server name
// and those no CMDdy has the hostname for.
func (f *Forwarder) Own(port int, handle func(c net.Conn, isTLS bool)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	fw := Forward{Proto: "tcp", Port: port}
	k := portKey(fw)
	if cur := f.ports[k]; cur != nil { // already forwarded: open it again as the agent's own
		cur.cancel()
		_ = cur.closer.Close()
		delete(f.ports, k)
	}
	p := &publicPort{own: handle}
	p.routes.Store(&routes{})
	err := f.listen(p, fw)
	if err == nil {
		if f.ports == nil {
			f.ports = map[string]*publicPort{}
		}
		f.own, f.ports[k] = k, p
	}
	f.rebuild()
	return err
}

// portKey identifies the port of a forward.
func portKey(fw Forward) string { return fw.Proto + " " + ListenAddr(fw.Bind, fw.Port) }

// Stop closes every port and connection at once, so the ports are free again.
func (f *Forwarder) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.own = ""
	for len(f.clients) > 0 {
		f.dropLocked(f.clients[0])
	}
	f.rebuild()
}

// rebuild opens and closes ports to match every client's forwards and works out who gets
// what. Called with f.mu held.
func (f *Forwarder) rebuild() {
	slices.SortStableFunc(f.clients, func(a, b *Client) int { return a.Order - b.Order })
	claims := map[string][]*claim{}
	var keys []string
	for _, c := range f.clients {
		c.status = make([]ForwardStatus, len(c.fwds))
		for i, fw := range c.fwds {
			if fw.Proto != "udp" {
				fw.Proto = "tcp"
			}
			c.status[i] = ForwardStatus{ID: fw.ID, OK: true}
			k := portKey(fw)
			if claims[k] == nil {
				keys = append(keys, k)
			}
			claims[k] = append(claims[k], &claim{c, fw, &c.status[i]})
		}
	}
	for k, p := range f.ports {
		if claims[k] == nil {
			if k == f.own {
				p.routes.Store(&routes{})
				continue
			}
			p.cancel()
			_ = p.closer.Close()
			delete(f.ports, k)
		}
	}
	if f.ports == nil {
		f.ports = map[string]*publicPort{}
	}
	for _, k := range keys {
		r := assign(claims[k])
		if p := f.ports[k]; p != nil {
			p.routes.Store(r)
			continue
		}
		if r.raw == nil && r.hosts == nil {
			continue // every claim was refused
		}
		p := &publicPort{}
		p.routes.Store(r)
		if err := f.listen(p, claims[k][0].fw); err != nil {
			f.logf("forward %s failed: %v", k, err)
			for _, cl := range claims[k] {
				if cl.st.OK {
					cl.st.OK, cl.st.Error = false, err.Error()
				}
			}
			continue
		}
		f.ports[k] = p
	}
}

// assign decides who gets a port's traffic. The first claim sets whether the port has one
// owner or is shared by hostname; later claims that don't fit are refused.
func assign(cs []*claim) *routes {
	r := &routes{}
	for _, cl := range cs {
		switch {
		case !cl.fw.ByHost && len(cl.c.AllowHosts) > 0 && (cl.fw.Port == 80 || cl.fw.Port == 443):
			cl.st.OK, cl.st.Error = false, "this agent limits your hostnames, so ports 80 and 443 can only be shared by hostname"
		case r.raw != nil:
			cl.st.OK, cl.st.Error = false, "the port is already used on this agent"
		case !cl.fw.ByHost && r.hosts != nil:
			cl.st.OK, cl.st.Error = false, "the port is shared by hostname on this agent"
		case !cl.fw.ByHost:
			r.raw = cl
		default:
			if r.hosts == nil {
				r.hosts = map[string]*claim{}
			}
			for _, h := range cl.fw.Hosts {
				h = normalizeHost(h)
				switch cur := r.hosts[h]; {
				case h == "" || (cur != nil && cur.c == cl.c):
				case !hostAllowed(cl.c.AllowHosts, h):
					cl.st.Denied = append(cl.st.Denied, h)
				case cur != nil:
					cl.st.Conflicts = append(cl.st.Conflicts, h)
				default:
					r.hosts[h] = cl
				}
			}
			switch {
			case !cl.fw.Default || (r.other != nil && r.other.c == cl.c):
			case !hostAllowed(cl.c.AllowHosts, "*"):
				cl.st.Denied = append(cl.st.Denied, "*")
			case r.other != nil:
				cl.st.Conflicts = append(cl.st.Conflicts, "*")
			default:
				r.other = cl
			}
		}
	}
	return r
}

func (f *Forwarder) listen(p *publicPort, fw Forward) error {
	addr := ListenAddr(fw.Bind, fw.Port)
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	if fw.Proto != "udp" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			cancel()
			return err
		}
		p.closer = ln
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					time.Sleep(50 * time.Millisecond) // such as too many open files
					continue
				}
				go p.serveTCP(ctx, c)
			}
		}()
		return nil
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		cancel()
		return err
	}
	pc, err := net.ListenUDP("udp", ua)
	if err != nil {
		cancel()
		return err
	}
	p.closer = pc
	var quic quicSniffer
	go RelayUDP(ctx, pc, func(client string, pkt []byte) (net.Conn, [][]byte, error) {
		r := p.routes.Load()
		cl, first := r.raw, [][]byte{pkt}
		if cl == nil {
			host, packets, done := quic.add(client, pkt)
			if !done {
				return nil, nil, nil
			}
			if cl, first = r.lookup(host), packets; cl == nil {
				return nil, nil, nil
			}
		}
		up, err := cl.c.Dial(ctx, cl.fw)
		if err != nil {
			return nil, nil, err
		}
		if !cl.c.track(up) {
			return nil, nil, net.ErrClosed
		}
		return OnClose(up, func() { cl.c.untrack(up) }), first, nil
	})
	return nil
}

func (p *publicPort) serveTCP(ctx context.Context, c net.Conn) {
	cl := p.routes.Load().raw
	var head []byte
	if cl == nil || p.own != nil {
		host, b, isTLS, err := peekHost(c)
		if err != nil {
			_ = c.Close()
			return
		}
		r := p.routes.Load()
		if cl = r.raw; cl == nil {
			cl = r.lookup(host)
		}
		if p.own != nil && (cl == nil || strings.HasPrefix(host, directPrefix)) {
			p.own(&headConn{Conn: c, head: b}, isTLS)
			return
		}
		if cl == nil {
			refuse(c, isTLS)
			return
		}
		head = b
	}
	if !cl.c.track(c) {
		return
	}
	defer cl.c.untrack(c)
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	up, err := cl.c.Dial(dctx, cl.fw)
	cancel()
	if err != nil {
		_ = c.Close()
		return
	}
	if !cl.c.track(up) {
		_ = c.Close()
		return
	}
	defer cl.c.untrack(up)
	err = WriteProxyHeader(up, c.RemoteAddr(), c.LocalAddr())
	if err == nil && len(head) > 0 {
		_, err = up.Write(head)
	}
	if err != nil {
		_ = c.Close()
		_ = up.Close()
		return
	}
	Pipe(c, up)
}

// OnClose returns c with f called when it is closed.
func OnClose(c net.Conn, f func()) net.Conn { return &hookedConn{Conn: c, f: f} }

type hookedConn struct {
	net.Conn
	f func()
}

func (h *hookedConn) Close() error {
	h.f()
	return h.Conn.Close()
}

// UDPDial opens the connection for a client without a flow. It returns the datagrams to
// send first (pkt is only valid during the call), or a nil connection to drop pkt or wait
// for more.
type UDPDial func(client string, pkt []byte) (up net.Conn, first [][]byte, err error)

// RelayUDP reads datagrams from pc (a public UDP socket on the agent, or CMDdy's end of
// the tunnel) and sends each client's flow through its own connection from dial; replies
// go back to that client. Flows idle for UDPIdle end.
func RelayUDP(ctx context.Context, pc net.PacketConn, dial UDPDial) {
	type flow struct {
		up   net.Conn
		last time.Time
	}
	var mu sync.Mutex
	flows := map[string]*flow{}
	ctx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel()
		mu.Lock()
		defer mu.Unlock()
		for _, fl := range flows {
			_ = fl.up.Close()
		}
	}()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			mu.Lock()
			for k, fl := range flows {
				if time.Since(fl.last) > UDPIdle {
					_ = fl.up.Close()
					delete(flows, k)
				}
			}
			mu.Unlock()
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, client, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		key := client.String()
		mu.Lock()
		fl := flows[key]
		mu.Unlock()
		first := [][]byte{buf[:n]}
		if fl == nil {
			var up net.Conn
			if up, first, err = dial(key, buf[:n]); err != nil || up == nil {
				continue
			}
			fl = &flow{up: up, last: time.Now()}
			mu.Lock()
			flows[key] = fl
			mu.Unlock()
			go func(fl *flow, client net.Addr) {
				b := make([]byte, 65535)
				for {
					m, err := fl.up.Read(b)
					if err != nil {
						break
					}
					_, _ = pc.WriteTo(b[:m], client)
				}
				// The other end is gone: the client's next datagram starts a new flow.
				_ = fl.up.Close()
				mu.Lock()
				if flows[key] == fl {
					delete(flows, key)
				}
				mu.Unlock()
			}(fl, client)
		}
		mu.Lock()
		fl.last = time.Now()
		mu.Unlock()
		for _, b := range first {
			_, _ = fl.up.Write(b)
		}
	}
}
