package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Cerothen/CMDdy/internal/portagent"
)

// source is where an installed agent gets its tunnels: compiled in (one CMDdy) or a config
// file (any number), which is read again when it changes.
type source struct {
	path string // config file ("" = compiled in)
	file portagent.File
}

// server runs every tunnel of the agent on one UDP port, with one set of public ports.
type server struct {
	port    *portagent.SharedPort
	fw      *portagent.Forwarder
	started time.Time
	agents  map[string]*agent // by the agent's private key
}

// agent is one CMDdy's tunnel: its own WireGuard interface plus an SSH server that only
// listens on the agent's tunnel address, where that CMDdy sends its commands.
type agent struct {
	srv    *server
	entry  portagent.TunnelEntry
	tun    *portagent.Tunnel
	client *portagent.Client
	ln     net.Listener

	mu     sync.Mutex
	owner  int // control session that set the forwards
	nextID int
}

// watchEvery is how often the config file is checked for changes.
const watchEvery = 3 * time.Second

func runAgent(ctx context.Context, src source, port int) error {
	sp, err := portagent.OpenShared(port)
	if err != nil {
		return fmt.Errorf("open UDP port %d: %w", port, err)
	}
	defer sp.Close()
	s := &server{port: sp, started: time.Now(), fw: &portagent.Forwarder{Logf: log.Printf}, agents: map[string]*agent{}}
	defer func() {
		s.fw.Stop()
		for _, a := range s.agents {
			a.stop()
		}
	}()
	log.Printf("cmddy-port-agent %s listening for WireGuard on UDP port %d", version, sp.Port)
	seen := modified(src.path)
	if err := s.apply(src.file); err != nil {
		if src.path == "" {
			return err
		}
		log.Printf("error: %v", err)
	}
	if src.path == "" {
		<-ctx.Done()
		log.Printf("stopping")
		return nil
	}
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("stopping")
			return nil
		case <-t.C:
		}
		now := modified(src.path)
		if now == seen {
			continue
		}
		seen = now
		f, err := portagent.LoadFile(src.path)
		if err != nil {
			log.Printf("error: config not reloaded: %v", err)
			continue
		}
		if f.Port != src.file.Port {
			log.Printf("the port changed to %d: restart the agent to use it", f.Port)
		}
		src.file = f
		if err := s.apply(f); err != nil {
			log.Printf("error: %v", err)
		}
	}
}

// modified identifies the current contents of a file ("" = missing).
func modified(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d %d", fi.ModTime().UnixNano(), fi.Size())
}

// apply starts, updates and stops tunnels to match f. Unchanged tunnels stay connected.
func (s *server) apply(f portagent.File) error {
	keep := map[string]bool{}
	for _, t := range f.Tunnels {
		keep[t.PrivateKey] = true
	}
	for k, a := range s.agents {
		if !keep[k] {
			log.Printf("tunnel %s removed", a.entry.Label())
			a.stop()
			delete(s.agents, k)
		}
	}
	if len(f.Tunnels) == 0 {
		log.Printf("the config has no tunnels, so no CMDdy can connect: add one with --import tunnel.json")
	}
	var errs []error
	for i, t := range f.Tunnels {
		if a := s.agents[t.PrivateKey]; a != nil {
			if a.entry.Config == t.Config {
				a.entry = t
				s.fw.Update(a.client, i, t.AllowHosts)
				continue
			}
			a.stop()
			delete(s.agents, t.PrivateKey)
		}
		a, err := s.start(t, i)
		if err != nil {
			errs = append(errs, fmt.Errorf("tunnel %s: %w", t.Label(), err))
			continue
		}
		s.agents[t.PrivateKey] = a
		log.Printf("tunnel %s ready (tunnel address %s)", t.Label(), t.Address)
	}
	return errors.Join(errs...)
}

// start opens one CMDdy's interface and its control SSH server.
func (s *server) start(t portagent.TunnelEntry, order int) (*agent, error) {
	addr, err1 := netip.ParseAddr(t.Address)
	peer, err2 := netip.ParseAddr(t.PeerIP)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	hostKey, err := ssh.ParsePrivateKey([]byte(t.HostKey))
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}
	login, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.ClientKey))
	if err != nil {
		return nil, fmt.Errorf("client key: %w", err)
	}
	tun, err := s.port.OpenTunnel(t.PrivateKey, addr, []portagent.Peer{{PublicKey: t.PeerKey, Address: peer}}, log.Printf)
	if err != nil {
		return nil, err
	}
	sc := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-cmddy-port-agent",
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), login.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	sc.AddHostKey(hostKey)
	ln, err := tun.Net.ListenTCPAddrPort(netip.AddrPortFrom(addr, portagent.SSHPort))
	if err != nil {
		tun.Close()
		return nil, fmt.Errorf("control listener: %w", err)
	}
	a := &agent{srv: s, entry: t, tun: tun, ln: ln, client: &portagent.Client{Tun: tun, Peer: peer, Order: order, AllowHosts: t.AllowHosts}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go a.serve(c, sc)
		}
	}()
	return a, nil
}

func (a *agent) stop() {
	a.mu.Lock()
	a.owner = -1 // a session still ending must not set forwards again
	a.srv.fw.Drop(a.client)
	a.mu.Unlock()
	_ = a.ln.Close()
	a.tun.Close()
}

func (a *agent) serve(c net.Conn, sc *ssh.ServerConfig) {
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	conn, chans, reqs, err := ssh.NewServerConn(c, sc)
	if err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	defer conn.Close()
	go ssh.DiscardRequests(reqs) // no port forwarding or other global requests
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go a.session(ch, creqs)
	}
}

func (a *agent) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		var p struct{ Command string }
		if ssh.Unmarshal(req.Payload, &p) != nil {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)
		go ssh.DiscardRequests(reqs)
		code := a.command(strings.TrimSpace(p.Command), ch)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
		return
	}
}

func (a *agent) command(cmd string, ch ssh.Channel) uint32 {
	switch cmd {
	case "forward":
		// The forwards stay open while this session does: CMDdy disconnecting (or
		// disabling the agent) closes them and every connection through them. Each
		// further list on the session replaces the one before (changed hostnames).
		dec := json.NewDecoder(ch)
		var fwds []portagent.Forward
		if err := dec.Decode(&fwds); err != nil {
			emit(ch, portagent.Event{Event: "error", Error: err.Error()})
			return 1
		}
		a.mu.Lock()
		if a.owner < 0 {
			a.mu.Unlock()
			return 1
		}
		a.nextID++
		id := a.nextID
		a.owner = id
		a.srv.fw.Drop(a.client)
		st := a.srv.fw.Set(a.client, fwds)
		a.mu.Unlock()
		for {
			emit(ch, portagent.Event{Event: "forwards", Version: version, Forwards: st})
			fwds = nil
			if dec.Decode(&fwds) != nil {
				break
			}
			a.mu.Lock()
			if a.owner != id {
				a.mu.Unlock()
				return 0
			}
			st = a.srv.fw.Set(a.client, fwds)
			a.mu.Unlock()
		}
		a.mu.Lock()
		if a.owner == id {
			a.srv.fw.Drop(a.client)
		}
		a.mu.Unlock()
		return 0
	case "health":
		emit(ch, portagent.Event{Event: "health", Version: version, OS: runtime.GOOS + "/" + runtime.GOARCH, WGPort: a.srv.port.Port,
			Uptime: int64(time.Since(a.srv.started).Seconds()), Forwards: a.srv.fw.Status(a.client)})
		return 0
	case "publicip":
		ip, err := publicIP()
		if err != nil {
			fmt.Fprintln(ch.Stderr(), err)
			return 1
		}
		fmt.Fprintln(ch, ip)
		return 0
	}
	fmt.Fprintf(ch.Stderr(), "unknown command %q\n", cmd)
	return 127
}

// publicIP asks a public service which address this host's connections come from.
func publicIP() (string, error) {
	cl := &http.Client{Timeout: 10 * time.Second}
	var last error
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"} {
		resp, err := cl.Get(u)
		if err != nil {
			last = err
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 100))
		resp.Body.Close()
		if a, err := netip.ParseAddr(strings.TrimSpace(string(b))); err == nil {
			return a.String(), nil
		}
		last = fmt.Errorf("%s answered %q", u, strings.TrimSpace(string(b)))
	}
	return "", last
}
