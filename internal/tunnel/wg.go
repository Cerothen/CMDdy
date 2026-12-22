package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/portagent"
)

// The WireGuard modes. CMDdy runs a userspace WireGuard interface (no TUN device) and
// dials the agent on the remote host; the agent opens the public ports (TCP and UDP)
// and sends each connection through the tunnel to CMDdy's tunnel address, where it is
// passed to the local destination (with a PROXY header for Caddy, like the built-in
// SSH client).
//
//   - SSH controlled: each connection logs in over SSH, uploads the cached agent build
//     for the remote OS/arch, starts it with the settings on standard input and stops it
//     when the SSH session ends.
//   - WireGuard Agent: installed cmddy-port-agent services; CMDdy sets their forwards over
//     SSH inside the tunnel and checks their health there. A dedicated agent has its keys
//     compiled in; a shared one serves several CMDdy instances from its config file and
//     picks the instance for web traffic by hostname, so CMDdy also sends it the hostnames
//     it serves.

// AgentStatus is the state of one WireGuard agent.
type AgentStatus struct {
	ID        int64                     `json:"id"`
	Name      string                    `json:"name"`
	State     string                    `json:"state"` // connecting, connected, error
	Error     string                    `json:"error,omitempty"`
	Endpoint  string                    `json:"endpoint,omitempty"`
	Handshake time.Time                 `json:"handshake,omitempty"`
	Version   string                    `json:"version,omitempty"`
	OS        string                    `json:"os,omitempty"`
	Forwards  []portagent.ForwardStatus `json:"forwards"`
}

// wgVPortBase + forward index is the port on CMDdy's tunnel address a forward arrives on.
const wgVPortBase = 20000

// handshakeTimeout drops a WireGuard run whose peer has not answered for this long.
const handshakeTimeout = 3 * time.Minute

// Sites are what Caddy serves: its main ports and the hostnames of the enabled hosts.
type Sites struct {
	HTTPPort, HTTPSPort int
	Hosts               []string
}

// WGHooks connect the WireGuard modes to the database and the agent builder.
type WGHooks struct {
	Interface func() (models.WGInterface, bool)
	Agents    func() []models.WGAgent
	// Sites returns what shared agents route by hostname.
	Sites func() Sites
	// AgentBinary returns the cached agent build for an OS/arch such as "linux-amd64",
	// building it first when needed.
	AgentBinary func(ctx context.Context, osArch string, logf func(string, ...any)) (string, error)
}

// HostsChanged tells the control sessions of shared agents that the hostnames may have
// changed. Their ports and connections stay open.
func (m *Manager) HostsChanged() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hosts != nil {
		close(m.hosts)
		m.hosts = nil
	}
}

// hostsChanged returns a channel closed by the next HostsChanged call.
func (m *Manager) hostsChanged() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hosts == nil {
		m.hosts = make(chan struct{})
	}
	return m.hosts
}

// agentForwards returns the forwards to send to an agent. On a shared agent, ports that
// lead to Caddy's HTTP and HTTPS ports are shared by hostname; others belong to one CMDdy.
func (m *Manager) agentForwards(a models.WGAgent, fwds []portagent.Forward, s models.TunnelSettings) []portagent.Forward {
	if !a.Shared() || m.WG.Sites == nil {
		return fwds
	}
	sites := m.WG.Sites()
	out := make([]portagent.Forward, len(fwds))
	for i, f := range fwds {
		if x := s.Forwards[f.ID]; x.Local() && (x.LocalPort == sites.HTTPSPort || (x.Protocol != "udp" && x.LocalPort == sites.HTTPPort)) {
			f.ByHost, f.Hosts, f.Default = true, sites.Hosts, a.CatchAll
		}
		out[i] = f
	}
	return out
}

func (m *Manager) setAgents(a []AgentStatus) {
	m.mu.Lock()
	m.st.Agents = a
	m.mu.Unlock()
}

func (m *Manager) updateAgent(id int64, f func(*AgentStatus)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.st.Agents {
		if m.st.Agents[i].ID == id {
			f(&m.st.Agents[i])
		}
	}
}

// beginRun resets the status for a new connection attempt and returns its generation.
func (m *Manager) beginRun(cancel context.CancelFunc, start time.Time, client string, fwd []string, passIP bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gen++
	m.cancel = cancel
	m.startedAt = start
	m.failRun = 0
	m.st.State = StateConnecting
	m.st.Client, m.st.ClientPath, m.st.PID = client, "", 0
	m.st.Forwards = fwd
	m.st.Since = time.Time{}
	m.st.ActiveConns = 0
	m.st.PassingIPs = passIP
	m.st.EchoPort, m.st.EchoSocket, m.st.ProbeVia = 0, "", ""
	m.st.Preflight = nil
	m.st.Cipher, m.st.CipherWhy, m.st.Socket = "", "", ""
	m.st.Agents = []AgentStatus{}
	return m.gen
}

func wgForwardDescs(fs []models.TunnelForward) []string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s %s:%d → %s:%d", f.Protocol, orAll(f.RemoteBind), f.RemotePort, destHost(f), f.LocalPort))
	}
	return out
}

// closeSet closes everything it holds when ctx ends.
type closeSet struct {
	mu   sync.Mutex
	done bool
	set  map[io.Closer]struct{}
}

func newCloseSet(ctx context.Context) *closeSet {
	c := &closeSet{set: map[io.Closer]struct{}{}}
	go func() {
		<-ctx.Done()
		c.mu.Lock()
		c.done = true
		s := c.set
		c.set = nil
		c.mu.Unlock()
		for x := range s {
			_ = x.Close()
		}
	}()
	return c
}

func (c *closeSet) add(x io.Closer) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		_ = x.Close()
		return false
	}
	c.set[x] = struct{}{}
	return true
}

func (c *closeSet) remove(x io.Closer) {
	c.mu.Lock()
	delete(c.set, x)
	c.mu.Unlock()
}

// proxyListener reads the agent's PROXY header from each connection, so the visitor's
// address shows as the connection's remote address.
type proxyListener struct{ net.Listener }

type proxiedConn struct {
	net.Conn
	src, dst net.Addr
}

func (c *proxiedConn) RemoteAddr() net.Addr { return c.src }
func (c *proxiedConn) LocalAddr() net.Addr  { return c.dst }
func (c *proxiedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (l proxyListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		src, dst, err := portagent.ReadProxyHeader(c)
		_ = c.SetReadDeadline(time.Time{})
		if err != nil {
			_ = c.Close()
			continue
		}
		pc := &proxiedConn{Conn: c, src: &net.TCPAddr{}, dst: &net.TCPAddr{}}
		if src != nil {
			pc.src, pc.dst = src, dst
		}
		return pc, nil
	}
}

// serveWG listens on CMDdy's tunnel address for every forward and returns the forwards
// to send to the agents (ID = index into s.Forwards).
func (m *Manager) serveWG(ctx context.Context, gen int, tun *portagent.Tunnel, addr netip.Addr, s models.TunnelSettings) ([]portagent.Forward, error) {
	cs := newCloseSet(ctx)
	var out []portagent.Forward
	for i, f := range s.Forwards {
		vp := netip.AddrPortFrom(addr, uint16(wgVPortBase+i))
		if f.Protocol == "udp" {
			pc, err := tun.Net.ListenUDPAddrPort(vp)
			if err != nil {
				return nil, err
			}
			cs.add(pc)
			dest := net.JoinHostPort(destHost(f), strconv.Itoa(f.LocalPort))
			go portagent.RelayUDP(ctx, pc, func(_ string, pkt []byte) (net.Conn, [][]byte, error) {
				up, err := net.DialTimeout("udp", dest, 5*time.Second)
				if err != nil {
					return nil, nil, err
				}
				if !cs.add(up) {
					return nil, nil, net.ErrClosed
				}
				return portagent.OnClose(up, func() { cs.remove(up) }), [][]byte{pkt}, nil
			})
		} else {
			ln, err := tun.Net.ListenTCPAddrPort(vp)
			if err != nil {
				return nil, err
			}
			cs.add(ln)
			go m.serveForward(ctx, gen, proxyListener{ln}, f, s.PassClientIP)
		}
		out = append(out, portagent.Forward{ID: i, Proto: f.Protocol, Bind: f.RemoteBind, Port: f.RemotePort, VPort: wgVPortBase + i})
	}
	return out, nil
}

// dialSSH logs in to the SSH server of the settings with the built-in client.
func (m *Manager) dialSSH(ctx context.Context, s models.TunnelSettings) (*ssh.Client, string, string, string) {
	auth, err := builtinAuth(s)
	if err != nil {
		return nil, "authentication failed", err.Error(), "Paste the private key in the tunnel settings, or give the path of a key file."
	}
	ciphers, _, _ := cipherOrder(s.Cipher)
	cfg := &ssh.ClientConfig{
		Config:        ssh.Config{Ciphers: ciphers},
		User:          s.User,
		Auth:          auth,
		Timeout:       20 * time.Second,
		ClientVersion: "SSH-2.0-cmddy",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			known := strings.TrimSpace(s.HostKey)
			if known == "" {
				if m.SaveHostKey != nil {
					m.SaveHostKey(fp)
				}
				m.logf("[tunnel] remembered the server's host key %s %s (first connection)", key.Type(), fp)
				return nil
			}
			if !strings.Contains(known, fp) {
				return errHostKeyChanged
			}
			return nil
		},
	}
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	d := &net.Dialer{Timeout: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "cannot reach the SSH server", err.Error(), "Check the remote host name and SSH port, and that the remote firewall allows SSH."
	}
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		_ = raw.Close()
		low := strings.ToLower(err.Error())
		switch {
		case errors.Is(err, errHostKeyChanged) || strings.Contains(low, "host key changed"):
			return nil, "host key changed", err.Error(), "The remote host's key is not the one seen before. If the server was reinstalled, choose Forget host key; otherwise someone may be intercepting the connection."
		case strings.Contains(low, "unable to authenticate") || strings.Contains(low, "no supported methods"):
			return nil, "authentication failed", err.Error(), "Check the user name and the key or password."
		}
		return nil, "SSH handshake failed", err.Error(), ""
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, reqs), "", "", ""
}

// RemoteOSArch maps "uname -sm" output (and, for MIPS, the ELF byte order of /bin/sh:
// 1 = little endian) to an agent platform such as "linux-amd64".
func RemoteOSArch(uname, elfOrder string) (string, error) {
	f := strings.Fields(strings.ToLower(uname))
	if len(f) < 2 {
		return "", fmt.Errorf("unexpected uname output %q", strings.TrimSpace(uname))
	}
	osName := map[string]string{"linux": "linux", "freebsd": "freebsd", "darwin": "darwin"}[f[0]]
	if osName == "" {
		return "", fmt.Errorf("the SSH-controlled agent needs Linux, FreeBSD or macOS on the remote host (found %s); use WireGuard Agent mode instead", f[0])
	}
	m := f[len(f)-1]
	arch := ""
	switch {
	case m == "x86_64" || m == "amd64":
		arch = "amd64"
	case m == "aarch64" || m == "arm64":
		arch = "arm64"
	case strings.HasPrefix(m, "armv") || m == "arm":
		arch = "arm"
	case m == "i386" || m == "i686" || m == "i586":
		arch = "386"
	case m == "riscv64":
		arch = "riscv64"
	case m == "mips":
		arch = "mips"
		if strings.TrimSpace(elfOrder) == "1" {
			arch = "mipsle"
		}
	}
	osArch := osName + "-" + arch
	if arch == "" || !models.ValidWGAgentOSArch(osArch) {
		return "", fmt.Errorf("no agent build for %s %s", f[0], m)
	}
	return osArch, nil
}

func remoteOSArch(ctx context.Context, client *ssh.Client) (string, error) {
	out, err := sessionOutput(ctx, client, "uname -sm")
	if err != nil {
		return "", fmt.Errorf("uname: %v", err)
	}
	order := ""
	if strings.Contains(strings.ToLower(out), "mips") {
		order, _ = sessionOutput(ctx, client, `sh -c 'head -c 6 /bin/sh | tail -c 1 | od -An -tu1'`)
	}
	return RemoteOSArch(out, order)
}

// uploadAgent copies the agent to ~/.cache/cmddy on the server (unless it is already
// there) and returns the command that starts it.
func uploadAgent(ctx context.Context, client *ssh.Client, local string) (string, error) {
	data, err := os.ReadFile(local)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	name := "cmddy-port-agent-" + hex.EncodeToString(sum[:8])
	dir := `"$HOME/.cache/cmddy"`
	path := `"$HOME/.cache/cmddy/` + name + `"`
	run := `sh -c 'exec ` + path + ` --stdin'`
	if out, _ := sessionOutput(ctx, client, `sh -c 'test -x `+path+` && echo present'`); strings.Contains(out, "present") {
		return run, nil
	}
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(data)
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	cmd := `sh -c 'umask 077 && mkdir -p ` + dir + ` && for f in "$HOME"/.cache/cmddy/cmddy-port-agent-*; do [ "$f" = "$HOME/.cache/cmddy/` + name + `" ] || rm -f "$f"; done; cat > ` + path + `.tmp && chmod 700 ` + path + `.tmp && mv ` + path + `.tmp ` + path + `'`
	if err := sess.Run(cmd); err != nil {
		return "", fmt.Errorf("upload the agent: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	return run, nil
}

// logLines writes each line of r to the tunnel log with a prefix.
func (m *Manager) logLines(r io.Reader, prefix string) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			m.logf("%s%s", prefix, t)
		}
	}
}

func uniquePorts(ps ...int) []int {
	var out []int
	seen := map[int]bool{}
	for _, p := range ps {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func (m *Manager) wgSetup() (models.WGInterface, netip.Addr, error) {
	if m.WG.Interface == nil {
		return models.WGInterface{}, netip.Addr{}, errors.New("WireGuard is not available")
	}
	iface, ok := m.WG.Interface()
	if !ok {
		return iface, netip.Addr{}, errors.New("the WireGuard interface has not been created yet")
	}
	addr, err := netip.ParseAddr(iface.Address)
	if err != nil {
		return iface, addr, fmt.Errorf("the WireGuard interface has no valid address: %v", err)
	}
	return iface, addr, nil
}

func failedForwards(st []portagent.ForwardStatus, fs []models.TunnelForward) []string {
	var bad []string
	for _, x := range st {
		if !x.OK && x.ID >= 0 && x.ID < len(fs) {
			f := fs[x.ID]
			bad = append(bad, fmt.Sprintf("%s %s:%d: %s", f.Protocol, orAll(f.RemoteBind), f.RemotePort, x.Error))
		}
	}
	return bad
}

// refusedHosts describes the hostnames a shared agent sends elsewhere.
func refusedHosts(st []portagent.ForwardStatus) []string {
	name := func(hs []string) string {
		out := append([]string(nil), hs...)
		for i, h := range out {
			if h == "*" {
				out[i] = "unmatched traffic"
			}
		}
		return strings.Join(out, ", ")
	}
	var out []string
	for _, x := range st {
		if len(x.Conflicts) > 0 {
			out = append(out, fmt.Sprintf("forward %d: another CMDdy on this agent already serves %s", x.ID+1, name(x.Conflicts)))
		}
		if len(x.Denied) > 0 {
			out = append(out, fmt.Sprintf("forward %d: the agent's allow_hosts does not include %s", x.ID+1, name(x.Denied)))
		}
	}
	return out
}

// runWGSSH runs the SSH-controlled WireGuard agent until it stops.
func (m *Manager) runWGSSH(s models.TunnelSettings, stop <-chan struct{}) (time.Duration, string, bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	fwd := wgForwardDescs(s.Forwards)
	gen := m.beginRun(cancel, start, "WireGuard (SSH controlled)", fwd, s.PassClientIP)
	m.logf("[tunnel] connecting to %s@%s:%d to start the WireGuard agent (%s)", s.User, s.Host, s.Port, strings.Join(fwd, ", "))
	fail := func(r, errText, hint string) (time.Duration, string, bool) {
		m.setState(StateError, errText, hint)
		m.logf("[tunnel] %s", errText)
		ran := time.Since(start)
		m.endRun(ran, r)
		return ran, r, false
	}
	iface, addr, err := m.wgSetup()
	if err != nil {
		return fail("WireGuard interface missing", err.Error(), "")
	}
	client, r, errText, hint := m.dialSSH(ctx, s)
	if client == nil {
		return fail(r, errText, hint)
	}
	defer client.Close()
	osArch, err := remoteOSArch(ctx, client)
	if err != nil {
		return fail("unsupported remote host", err.Error(), "")
	}
	if m.WG.AgentBinary == nil {
		return fail("no agent build", "agent builds are not available", "")
	}
	bin, err := m.WG.AgentBinary(ctx, osArch, m.logf)
	if err != nil {
		return fail("agent build failed", "building the agent for "+osArch+" failed: "+err.Error(), "See the build log in the tunnel log; the Go toolchain is downloaded automatically.")
	}
	run, err := uploadAgent(ctx, client, bin)
	if err != nil {
		return fail("agent upload failed", err.Error(), "The SSH user needs a writable home directory (the agent is kept in ~/.cache/cmddy).")
	}
	agentPriv, agentPub, err := portagent.GenerateWGKey()
	if err != nil {
		return fail("key generation failed", err.Error(), "")
	}
	agentIP := addr.Next()
	tun, err := portagent.Open(iface.PrivateKey, addr, 0, nil, m.logf)
	if err != nil {
		return fail("WireGuard failed", err.Error(), "")
	}
	defer tun.Close()
	fwds, err := m.serveWG(ctx, gen, tun, addr, s)
	if err != nil {
		return fail("WireGuard failed", err.Error(), "")
	}

	sess, err := client.NewSession()
	if err != nil {
		return fail("SSH session failed", err.Error(), "")
	}
	defer sess.Close()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	stderr, _ := sess.StderrPipe()
	go m.logLines(stderr, "[agent] ")
	if err := sess.Start(run); err != nil {
		return fail("agent start failed", err.Error(), "")
	}
	spec := portagent.Spec{PrivateKey: agentPriv, Address: agentIP.String(), PeerKey: iface.PublicKey, PeerIP: addr.String(),
		Ports: uniquePorts(s.Port, s.WGPort), Forwards: fwds}
	if err := json.NewEncoder(stdin).Encode(spec); err != nil {
		return fail("agent start failed", err.Error(), "")
	}
	events := make(chan portagent.Event, 8)
	go func() {
		defer close(events)
		dec := json.NewDecoder(stdout)
		for {
			var e portagent.Event
			if dec.Decode(&e) != nil {
				return
			}
			events <- e
		}
	}()
	wait := func() (portagent.Event, bool) {
		select {
		case e, ok := <-events:
			return e, ok
		case <-time.After(30 * time.Second):
			return portagent.Event{}, false
		case <-stop:
			return portagent.Event{}, false
		}
	}
	ready, ok := wait()
	if !ok || ready.Event != "ready" {
		msg := "the agent did not start"
		if ready.Error != "" {
			msg += ": " + ready.Error
		}
		return fail("agent start failed", msg, "")
	}
	endpoint, err := portagent.ResolveEndpoint(s.Host, ready.WGPort)
	if err != nil {
		return fail("cannot resolve the server", err.Error(), "")
	}
	m.setAgents([]AgentStatus{{ID: 0, Name: s.Host, State: StateConnecting, Endpoint: endpoint, Version: ready.Version, OS: ready.OS, Forwards: []portagent.ForwardStatus{}}})
	m.logf("[tunnel] agent %s (%s) started; WireGuard on UDP %s", ready.Version, ready.OS, endpoint)
	if err := tun.AddPeer(portagent.Peer{PublicKey: agentPub, Address: agentIP, Endpoint: endpoint, Keepalive: portagent.Keepalive}); err != nil {
		return fail("WireGuard failed", err.Error(), "")
	}
	if fe, ok := wait(); ok && fe.Event == "forwards" {
		m.updateAgent(0, func(a *AgentStatus) { a.Forwards = fe.Forwards })
		if bad := failedForwards(fe.Forwards, s.Forwards); len(bad) > 0 {
			for _, b := range bad {
				m.logf("[tunnel] the agent could not open %s", b)
			}
			m.updateAgent(0, func(a *AgentStatus) { a.Error = "port forward failed: " + strings.Join(bad, "; ") })
		}
	}
	// Wait for the first handshake.
	deadline := time.Now().Add(20 * time.Second)
	for tun.LastHandshake(agentPub).IsZero() {
		if time.Now().After(deadline) {
			return fail("no WireGuard handshake", fmt.Sprintf("no WireGuard handshake with %s", endpoint),
				fmt.Sprintf("Allow UDP port %d in the remote host's firewall (and any cloud security group).", ready.WGPort))
		}
		select {
		case <-stop:
			ran := time.Since(start)
			m.endRun(ran, "stopped")
			return ran, "stopped", false
		case <-time.After(250 * time.Millisecond):
		}
	}
	m.mu.Lock()
	m.st.State = StateConnected
	m.st.Since = time.Now()
	m.st.ConnectMs = float64(time.Since(start).Microseconds()) / 1000
	m.st.LastError, m.st.Hint = "", ""
	m.addLogLocked("[tunnel] connected; forwarding " + strings.Join(fwd, ", "))
	m.mu.Unlock()
	m.updateAgent(0, func(a *AgentStatus) {
		a.State = StateConnected
		a.Handshake = tun.LastHandshake(agentPub)
	})
	m.markUp(s, fwd)
	remote := func(ctx context.Context, cmd string) (string, error) { return sessionOutput(ctx, client, cmd) }
	m.setRemote(remote)
	defer m.setRemote(nil)

	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	reason := ""
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for reason == "" {
		select {
		case err := <-done:
			reason = "the agent stopped"
			if err != nil {
				reason += ": " + err.Error()
			}
		case <-stop:
			reason = "stopped"
		case <-m.kick:
			reason = "restart requested"
		case <-t.C:
			hs := tun.LastHandshake(agentPub)
			m.updateAgent(0, func(a *AgentStatus) { a.Handshake = hs })
			if time.Since(hs) > handshakeTimeout {
				reason = "WireGuard handshake timed out (no answer from the agent)"
			}
		}
	}
	cancel()
	_ = stdin.Close()
	ran := time.Since(start)
	m.endRun(ran, reason)
	return ran, reason, false
}

// runWGAgents connects to every enabled installed agent until stopped.
func (m *Manager) runWGAgents(s models.TunnelSettings, stop <-chan struct{}) (time.Duration, string, bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	fwd := wgForwardDescs(s.Forwards)
	gen := m.beginRun(cancel, start, "WireGuard Agent", fwd, s.PassClientIP)
	fail := func(r, errText, hint string) (time.Duration, string, bool) {
		m.setState(StateError, errText, hint)
		m.logf("[tunnel] %s", errText)
		ran := time.Since(start)
		m.endRun(ran, r)
		return ran, r, false
	}
	iface, addr, err := m.wgSetup()
	if err != nil {
		return fail("WireGuard interface missing", err.Error(), "")
	}
	var agents []models.WGAgent
	if m.WG.Agents != nil {
		for _, a := range m.WG.Agents() {
			if a.Enabled {
				agents = append(agents, a)
			}
		}
	}
	if len(agents) == 0 {
		return fail("no agents", "no agent is enabled", "Add an agent under Agents, install it on the remote host and enable it.")
	}
	tun, err := portagent.Open(iface.PrivateKey, addr, 0, nil, m.logf)
	if err != nil {
		return fail("WireGuard failed", err.Error(), "")
	}
	defer tun.Close()
	fwds, err := m.serveWG(ctx, gen, tun, addr, s)
	if err != nil {
		return fail("WireGuard failed", err.Error(), "")
	}
	// Dedupe: two agents on one ip:port can't both be reached; the later one is skipped.
	sts := make([]AgentStatus, 0, len(agents))
	seen := map[string]string{}
	var run []models.WGAgent
	var eps []string
	for _, a := range agents {
		st := AgentStatus{ID: a.ID, Name: agentName(a), State: StateConnecting, Forwards: []portagent.ForwardStatus{}}
		ep, err := portagent.ResolveEndpoint(a.Host, a.UDPPort)
		switch {
		case err != nil:
			st.State, st.Error = StateError, "cannot resolve "+a.Host+": "+err.Error()
		case a.OutOfSync(iface.PublicKey):
			st.State, st.Error = StateError, "built for an older WireGuard interface: rebuild and reinstall this agent"
			if a.Shared() {
				st.Error = "exported for an older WireGuard interface: download the config again and import it on the agent"
			}
		case seen[ep] != "":
			st.State, st.Error = StateError, fmt.Sprintf("same address %s as agent %s; skipped", ep, seen[ep])
			msg := fmt.Sprintf("agent %s skipped: it resolves to %s like agent %s", st.Name, ep, seen[ep])
			m.logf("[tunnel] %s", msg)
			if m.Audit != nil {
				m.Audit("tunnel_agent_duplicate", msg)
			}
			m.notify("agent-duplicate", "Port tunnel: duplicate agent address", msg)
		default:
			seen[ep] = st.Name
			st.Endpoint = ep
			run = append(run, a)
			eps = append(eps, ep)
		}
		sts = append(sts, st)
	}
	m.setAgents(sts)
	if len(run) == 0 {
		return fail("no reachable agents", "no agent can be reached", "Check the agents' host names and ports.")
	}
	m.logf("[tunnel] WireGuard Agent mode: %d agent(s), forwarding %s", len(run), strings.Join(fwd, ", "))
	var up sync.Once
	markUp := func() {
		up.Do(func() {
			m.mu.Lock()
			m.st.State = StateConnected
			m.st.Since = time.Now()
			m.st.ConnectMs = float64(time.Since(start).Microseconds()) / 1000
			m.st.LastError, m.st.Hint = "", ""
			m.addLogLocked("[tunnel] connected; forwarding " + strings.Join(fwd, ", "))
			m.mu.Unlock()
			m.markUp(s, fwd)
		})
	}
	for i, a := range run {
		ip, err := netip.ParseAddr(a.TunnelIP)
		if err != nil {
			m.updateAgent(a.ID, func(x *AgentStatus) { x.State, x.Error = StateError, "invalid tunnel address" })
			continue
		}
		if err := tun.AddPeer(portagent.Peer{PublicKey: a.PublicKey, Address: ip, Endpoint: eps[i], Keepalive: portagent.Keepalive}); err != nil {
			m.updateAgent(a.ID, func(x *AgentStatus) { x.State, x.Error = StateError, err.Error() })
			continue
		}
		var mine []portagent.Forward
		for _, f := range fwds {
			if s.Forwards[f.ID].ForAgent(a.ID) {
				mine = append(mine, f)
			}
		}
		go m.controlAgent(ctx, tun, a, ip, mine, s, markUp)
	}
	reason := ""
	select {
	case <-stop:
		reason = "stopped"
	case <-m.kick:
		reason = "restart requested"
	}
	cancel()
	ran := time.Since(start)
	m.endRun(ran, reason)
	return ran, reason, false
}

func agentName(a models.WGAgent) string {
	if a.Name != "" {
		return a.Name
	}
	return a.Host
}

// agentRetryMax caps the wait between tries to reach an agent. It is short because a try
// is cheap and an agent is often started after CMDdy began looking for it.
const agentRetryMax = 10 * time.Second

// agentRetryWait is the wait before the next try: it starts at a second, doubles after
// each failure and starts over once the agent was connected.
func agentRetryWait(prev time.Duration, connected bool) time.Duration {
	if connected || prev <= 0 {
		return time.Second
	}
	return min(prev*2, agentRetryMax)
}

// controlAgent keeps one installed agent's forwards open over SSH inside the tunnel,
// checks its health and reconnects (resolving its host name again) when it fails.
func (m *Manager) controlAgent(ctx context.Context, tun *portagent.Tunnel, a models.WGAgent, ip netip.Addr, fwds []portagent.Forward, s models.TunnelSettings, markUp func()) {
	signer, err1 := ssh.ParsePrivateKey([]byte(a.SSHClientKey))
	host, err2 := ssh.ParsePrivateKey([]byte(a.SSHHostKey))
	if err := errors.Join(err1, err2); err != nil {
		m.updateAgent(a.ID, func(x *AgentStatus) { x.State, x.Error = StateError, "stored keys: "+err.Error() })
		return
	}
	if fwds == nil {
		fwds = []portagent.Forward{}
	}
	cfg := &ssh.ClientConfig{User: "cmddy", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
		Timeout: 15 * time.Second, ClientVersion: "SSH-2.0-cmddy"}
	var wait time.Duration
	last := ""
	for ctx.Err() == nil {
		connected := false
		err := m.agentSession(ctx, tun, a, ip, fwds, s, cfg, func() { connected = true; markUp() })
		if ctx.Err() != nil {
			return
		}
		m.updateAgent(a.ID, func(x *AgentStatus) {
			x.State, x.Error = StateError, err.Error()
			x.Handshake = tun.LastHandshake(a.PublicKey)
		})
		// An agent that stays away is logged once, not on every try.
		if msg := err.Error(); connected || msg != last {
			last = msg
			m.logf("[tunnel] agent %s: %s; retrying until it answers", agentName(a), msg)
		}
		if ep, rerr := portagent.ResolveEndpoint(a.Host, a.UDPPort); rerr == nil {
			_ = tun.SetEndpoint(a.PublicKey, ep)
			m.updateAgent(a.ID, func(x *AgentStatus) { x.Endpoint = ep })
		}
		wait = agentRetryWait(wait, connected)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (m *Manager) agentSession(ctx context.Context, tun *portagent.Tunnel, a models.WGAgent, ip netip.Addr, fwds []portagent.Forward, s models.TunnelSettings, cfg *ssh.ClientConfig, markUp func()) error {
	dctx, dcancel := context.WithTimeout(ctx, 20*time.Second)
	raw, err := tun.Net.DialContextTCPAddrPort(dctx, netip.AddrPortFrom(ip, portagent.SSHPort))
	dcancel()
	if err != nil {
		return fmt.Errorf("no answer through the tunnel (is the agent running and its UDP port %d open?): %v", a.UDPPort, err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(raw, ip.String(), cfg)
	if err != nil {
		_ = raw.Close()
		return fmt.Errorf("control login failed (rebuild and reinstall the agent if its keys changed): %v", err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start("forward"); err != nil {
		return err
	}
	changed := m.hostsChanged()
	sent := m.agentForwards(a, fwds, s)
	enc, dec := json.NewEncoder(stdin), json.NewDecoder(stdout)
	if err := enc.Encode(sent); err != nil {
		return err
	}
	var ev portagent.Event
	if err := dec.Decode(&ev); err != nil {
		return fmt.Errorf("no answer to the forward request: %v", err)
	}
	if ev.Error != "" {
		return errors.New(ev.Error)
	}
	var rmu sync.Mutex
	last := ""
	report := func(st []portagent.ForwardStatus) {
		rmu.Lock()
		defer rmu.Unlock()
		bad := failedForwards(st, s.Forwards)
		m.updateAgent(a.ID, func(x *AgentStatus) {
			x.State, x.Error, x.Forwards = StateConnected, "", st
			x.Handshake = tun.LastHandshake(a.PublicKey)
			if len(bad) > 0 {
				x.State, x.Error = StateError, "port forward failed: "+strings.Join(bad, "; ")
			}
		})
		lines := slices.Concat(bad, refusedHosts(st))
		if now := strings.Join(lines, "\n"); now != last {
			last = now
			for _, l := range lines {
				m.logf("[tunnel] agent %s: %s", agentName(a), l)
			}
		}
	}
	m.updateAgent(a.ID, func(x *AgentStatus) { x.Version = ev.Version })
	report(ev.Forwards)
	m.logf("[tunnel] agent %s connected (%s)", agentName(a), ev.Version)
	markUp()

	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	// Answers to later hostname lists.
	go func() {
		for {
			var e portagent.Event
			if dec.Decode(&e) != nil {
				return
			}
			if e.Event == "forwards" {
				report(e.Forwards)
			}
		}
	}()
	every := time.Duration(s.ProbeSec) * time.Second
	t := time.NewTicker(every)
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			if err == nil {
				err = io.EOF
			}
			return fmt.Errorf("control session ended: %v", err)
		case <-changed:
			changed = m.hostsChanged()
			if now := m.agentForwards(a, fwds, s); !reflect.DeepEqual(now, sent) {
				if err := enc.Encode(now); err != nil {
					return fmt.Errorf("send the hostnames: %v", err)
				}
				sent = now
				m.logf("[tunnel] agent %s: hostnames updated", agentName(a))
			}
			continue
		case <-t.C:
		}
		hctx, hcancel := context.WithTimeout(ctx, 10*time.Second)
		out, err := sessionOutput(hctx, client, "health")
		hcancel()
		var h portagent.Event
		if err == nil {
			err = json.Unmarshal([]byte(out), &h)
		}
		if err != nil {
			fails++
			if fails >= s.ProbeFailures {
				return fmt.Errorf("health check failed %d times: %v", fails, err)
			}
			continue
		}
		fails = 0
		m.updateAgent(a.ID, func(x *AgentStatus) {
			x.Handshake = tun.LastHandshake(a.PublicKey)
			x.OS = h.OS
		})
		if a.Shared() {
			report(h.Forwards) // another instance connecting or leaving can change it
		}
	}
}
