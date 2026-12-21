package portagent

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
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

// Forwarder opens the agent's public ports and sends what arrives through the tunnel
// to the peer (CMDdy). TCP connections start with a PROXY header carrying the visitor's
// address.
type Forwarder struct {
	Tun  *Tunnel
	Peer netip.Addr
	Logf func(string, ...any)

	mu      sync.Mutex
	closers map[io.Closer]struct{}
	ctx     context.Context
	cancel  context.CancelFunc
}

func (f *Forwarder) logf(format string, a ...any) {
	if f.Logf != nil {
		f.Logf(format, a...)
	}
}

func (f *Forwarder) track(c io.Closer) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closers == nil || f.ctx.Err() != nil {
		_ = c.Close()
		return false
	}
	f.closers[c] = struct{}{}
	return true
}

func (f *Forwarder) untrack(c io.Closer) {
	f.mu.Lock()
	delete(f.closers, c)
	f.mu.Unlock()
}

// ListenAddr is the address a forward binds on the agent's host.
func ListenAddr(bind string, port int) string {
	bind = strings.Trim(strings.TrimSpace(bind), "[]")
	if bind == "0.0.0.0" || bind == "*" {
		bind = ""
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
}

// Start stops any running forwards, opens fwds and reports each one's result.
func (f *Forwarder) Start(fwds []Forward) []ForwardStatus {
	f.Stop()
	f.mu.Lock()
	f.closers = map[io.Closer]struct{}{}
	f.ctx, f.cancel = context.WithCancel(context.Background())
	f.mu.Unlock()
	out := make([]ForwardStatus, 0, len(fwds))
	for _, fw := range fwds {
		st := ForwardStatus{ID: fw.ID, OK: true}
		var err error
		if fw.Proto == "udp" {
			err = f.startUDP(fw)
		} else {
			err = f.startTCP(fw)
		}
		if err != nil {
			st.OK, st.Error = false, err.Error()
			f.logf("forward %s %s failed: %v", fw.Proto, ListenAddr(fw.Bind, fw.Port), err)
		}
		out = append(out, st)
	}
	return out
}

// Stop closes every listener and connection at once, so the ports are free again.
func (f *Forwarder) Stop() {
	f.mu.Lock()
	cs := f.closers
	f.closers = nil
	if f.cancel != nil {
		f.cancel()
	}
	f.mu.Unlock()
	for c := range cs {
		_ = c.Close()
	}
}

func (f *Forwarder) target(fw Forward) netip.AddrPort {
	return netip.AddrPortFrom(f.Peer, uint16(fw.VPort))
}

func (f *Forwarder) startTCP(fw Forward) error {
	ln, err := net.Listen("tcp", ListenAddr(fw.Bind, fw.Port))
	if err != nil {
		return err
	}
	if !f.track(ln) {
		return fmt.Errorf("stopped")
	}
	ctx := f.ctx
	go func() {
		defer f.untrack(ln)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if !f.track(c) {
					return
				}
				defer f.untrack(c)
				dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				up, err := f.Tun.Net.DialContextTCPAddrPort(dctx, f.target(fw))
				cancel()
				if err != nil {
					_ = c.Close()
					return
				}
				if !f.track(up) {
					_ = c.Close()
					return
				}
				defer f.untrack(up)
				if WriteProxyHeader(up, c.RemoteAddr(), c.LocalAddr()) != nil {
					_ = c.Close()
					_ = up.Close()
					return
				}
				Pipe(c, up)
			}()
		}
	}()
	return nil
}

func (f *Forwarder) startUDP(fw Forward) error {
	addr, err := net.ResolveUDPAddr("udp", ListenAddr(fw.Bind, fw.Port))
	if err != nil {
		return err
	}
	pc, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	if !f.track(pc) {
		return fmt.Errorf("stopped")
	}
	go func() {
		defer f.untrack(pc)
		RelayUDP(f.ctx, pc, func() (net.Conn, error) {
			return f.Tun.Net.DialUDPAddrPort(netip.AddrPort{}, f.target(fw))
		}, f.track, f.untrack)
	}()
	return nil
}

// RelayUDP reads datagrams from pc (a public UDP socket on the agent, or CMDdy's end
// of the tunnel) and sends each client's flow through its own
// connection from dial; replies go back to that client. Flows idle for UDPIdle end.
func RelayUDP(ctx context.Context, pc net.PacketConn, dial func() (net.Conn, error), track func(io.Closer) bool, untrack func(io.Closer)) {
	type flow struct {
		up   net.Conn
		last time.Time
	}
	var mu sync.Mutex
	flows := map[string]*flow{}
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
		if fl == nil {
			up, err := dial()
			if err != nil || !track(up) {
				mu.Unlock()
				continue
			}
			fl = &flow{up: up}
			flows[key] = fl
			go func(up net.Conn, client net.Addr) {
				defer untrack(up)
				b := make([]byte, 65535)
				for {
					m, err := up.Read(b)
					if err != nil {
						return
					}
					_, _ = pc.WriteTo(b[:m], client)
				}
			}(up, client)
		}
		fl.last = time.Now()
		up := fl.up
		mu.Unlock()
		_, _ = up.Write(buf[:n])
	}
}
