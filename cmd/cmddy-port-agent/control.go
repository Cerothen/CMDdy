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
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Cerothen/CMDdy/internal/portagent"
)

// agent is an installed agent: WireGuard on its port plus an SSH server that only
// listens on the agent's tunnel address, where CMDdy sends its commands.
type agent struct {
	cfg     portagent.Config
	tun     *portagent.Tunnel
	fw      *portagent.Forwarder
	started time.Time

	mu     sync.Mutex
	owner  int // control session that set the forwards
	nextID int
	status []portagent.ForwardStatus
}

func runAgent(ctx context.Context, cfg portagent.Config, port int) error {
	addr, err1 := netip.ParseAddr(cfg.Address)
	peer, err2 := netip.ParseAddr(cfg.PeerIP)
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("compiled-in configuration: %w", err)
	}
	hostKey, err := ssh.ParsePrivateKey([]byte(cfg.HostKey))
	if err != nil {
		return fmt.Errorf("compiled-in host key: %w", err)
	}
	client, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cfg.ClientKey))
	if err != nil {
		return fmt.Errorf("compiled-in client key: %w", err)
	}
	tun, err := portagent.Open(cfg.PrivateKey, addr, port, []portagent.Peer{{PublicKey: cfg.PeerKey, Address: peer}}, log.Printf)
	if err != nil {
		return err
	}
	defer tun.Close()
	a := &agent{cfg: cfg, tun: tun, started: time.Now(), fw: &portagent.Forwarder{Tun: tun, Peer: peer, Logf: log.Printf}}
	defer a.fw.Stop()

	sc := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-cmddy-port-agent",
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), client.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	sc.AddHostKey(hostKey)
	ln, err := tun.Net.ListenTCPAddrPort(netip.AddrPortFrom(addr, portagent.SSHPort))
	if err != nil {
		return fmt.Errorf("control listener: %w", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	log.Printf("cmddy-port-agent %s listening for WireGuard on UDP port %d (tunnel address %s)", version, tun.Port, addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				log.Printf("stopping")
				return nil
			}
			return err
		}
		go a.serve(c, sc)
	}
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
		// disabling the agent) closes them and every connection through them.
		dec := json.NewDecoder(ch)
		var fwds []portagent.Forward
		if err := dec.Decode(&fwds); err != nil {
			emit(ch, portagent.Event{Event: "error", Error: err.Error()})
			return 1
		}
		a.mu.Lock()
		a.nextID++
		id := a.nextID
		a.owner = id
		a.status = a.fw.Start(fwds)
		st := a.status
		a.mu.Unlock()
		emit(ch, portagent.Event{Event: "forwards", Version: version, Forwards: st})
		_, _ = io.Copy(io.Discard, io.MultiReader(dec.Buffered(), ch))
		a.mu.Lock()
		if a.owner == id {
			a.fw.Stop()
			a.status = nil
		}
		a.mu.Unlock()
		return 0
	case "health":
		a.mu.Lock()
		st := a.status
		a.mu.Unlock()
		emit(ch, portagent.Event{Event: "health", Version: version, OS: runtime.GOOS + "/" + runtime.GOARCH, WGPort: a.tun.Port,
			Uptime: int64(time.Since(a.started).Seconds()), Forwards: st})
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
