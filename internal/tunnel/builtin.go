package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Cerothen/CMDdy/internal/models"
)

// The built-in client is CMDdy's own SSH client. It asks the server for the same
// remote forwards as "ssh -R", but it also reads the visitor's address that the SSH server
// sends with every forwarded connection (RFC 4254, "originator address") and hands it to
// Caddy in a PROXY protocol header. Everything still travels inside the one SSH connection;
// nothing extra is needed on the remote host.

var errHostKeyChanged = errors.New("the server's host key changed")

// builtinAuth returns the authentication methods for the settings.
func builtinAuth(s models.TunnelSettings) ([]ssh.AuthMethod, error) {
	if s.Auth == "password" {
		pw := s.Password
		return []ssh.AuthMethod{
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range ans {
					ans[i] = pw
				}
				return ans, nil
			}),
		}, nil
	}
	b, err := os.ReadFile(s.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("the SSH key file can't be read: %v", err)
	}
	if strings.HasPrefix(strings.TrimSpace(string(b)), "PuTTY-User-Key-File") {
		return nil, fmt.Errorf("this is a PuTTY .ppk key; the built-in client needs an OpenSSH key (PuTTYgen: Conversions > Export OpenSSH key), or switch the client to plink")
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		var pm *ssh.PassphraseMissingError
		if errors.As(err, &pm) {
			return nil, fmt.Errorf("the SSH key has a passphrase; use a key without one")
		}
		return nil, fmt.Errorf("the SSH key can't be read: %v", err)
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
}

// writeProxyHeader writes a PROXY protocol v2 header for a TCP connection from src to dst.
func writeProxyHeader(w io.Writer, src, dst *net.TCPAddr) error {
	hdr := []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21}
	if src == nil || src.IP == nil {
		// Address unknown: a LOCAL header (no address), so Caddy keeps the connection's own.
		hdr[12] = 0x20
		hdr = append(hdr, 0x00, 0x00, 0x00)
		_, err := w.Write(hdr)
		return err
	}
	dIP, dPort := net.IPv4zero, 0
	if dst != nil && dst.IP != nil {
		dIP, dPort = dst.IP, dst.Port
	}
	s4, d4 := src.IP.To4(), dIP.To4()
	var body []byte
	if s4 != nil && d4 != nil {
		hdr = append(hdr, 0x11) // TCP over IPv4
		body = append(append(body, s4...), d4...)
	} else {
		hdr = append(hdr, 0x21) // TCP over IPv6
		body = append(append(body, src.IP.To16()...), dIP.To16()...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(src.Port))
	body = binary.BigEndian.AppendUint16(body, uint16(dPort))
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(body)))
	_, err := w.Write(append(hdr, body...))
	return err
}

// runBuiltin connects with the built-in client and serves the forwards until the
// connection ends (or is stopped/restarted).
func (m *Manager) runBuiltin(s models.TunnelSettings, stop <-chan struct{}) (time.Duration, string, bool) {
	auth, err := builtinAuth(s)
	if err != nil {
		m.setState(StateError, err.Error(), "Paste the private key in the tunnel settings, or give the path of a key file.")
		m.logf("[tunnel] %v", err)
		return 0, err.Error(), false
	}
	var fwd []string
	for _, f := range s.Forwards {
		fwd = append(fwd, fmt.Sprintf("%s:%d → 127.0.0.1:%d", orAll(f.RemoteBind), f.RemotePort, f.LocalPort))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	m.mu.Lock()
	m.gen++
	gen := m.gen
	m.cancel = cancel
	m.startedAt = start
	m.failRun = 0
	m.st.State = StateConnecting
	m.st.Client, m.st.ClientPath, m.st.PID = "built-in", "", 0
	m.st.Forwards = fwd
	m.st.Since = time.Time{}
	m.st.ActiveConns = 0
	m.st.PassingIPs = s.PassClientIP
	m.st.EchoPort, m.st.EchoSocket, m.st.ProbeVia = 0, "", ""
	m.st.Preflight, m.st.Firewall = nil, nil
	ciphers, pref, why := cipherOrder(s.Cipher)
	m.st.Cipher, m.st.CipherWhy = pref, why
	ka := time.Duration(s.KeepAliveSec) * time.Second
	userTimeout := 3 * ka
	if userTimeout < 20*time.Second {
		userTimeout = 20 * time.Second
	}
	probeEvery := ka / 3
	if probeEvery < 2*time.Second {
		probeEvery = 2 * time.Second
	}
	m.st.Socket = fmt.Sprintf("TCP keep-alive every %s", probeEvery)
	if userTimeoutSupported {
		m.st.Socket += fmt.Sprintf(", unacknowledged data timeout %s", userTimeout)
	}
	m.addLogLocked(fmt.Sprintf("[tunnel] connecting to %s@%s:%d with the built-in client (%s)", s.User, s.Host, s.Port, strings.Join(fwd, ", ")))
	m.mu.Unlock()

	var reasonMu sync.Mutex
	reason := ""
	setReason := func(r string) {
		reasonMu.Lock()
		if reason == "" {
			reason = r
		}
		reasonMu.Unlock()
	}
	fail := func(r, errText, hint string) (time.Duration, string, bool) {
		m.setState(StateError, errText, hint)
		m.logf("[tunnel] %s", errText)
		ran := time.Since(start)
		m.endRun(ran, r)
		return ran, r, false
	}

	savedKey := false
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
				savedKey = true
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
	// TCP keep-alives and (on Linux) a user timeout notice a dead link at the socket
	// level, faster than the SSH keep-alives alone.
	dialer := &net.Dialer{Timeout: 20 * time.Second,
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: probeEvery, Interval: probeEvery, Count: 3},
		Control:         tuneSocket(userTimeout)}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fail("cannot reach the SSH server", err.Error(), "Check the remote host name and SSH port, and that the remote firewall allows SSH.")
	}
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		_ = raw.Close()
		low := strings.ToLower(err.Error())
		switch {
		case errors.Is(err, errHostKeyChanged) || strings.Contains(low, "host key changed"):
			return fail("host key changed", err.Error(), "The remote host's key is not the one seen before. If the server was reinstalled, choose Forget host key; otherwise someone may be intercepting the connection.")
		case strings.Contains(low, "unable to authenticate") || strings.Contains(low, "no supported methods"):
			return fail("authentication failed", err.Error(), "Check the user name and the key or password. For key login the public key must be in ~/.ssh/authorized_keys of that user on the remote host.")
		default:
			return fail("SSH handshake failed", err.Error(), "")
		}
	}
	_ = raw.SetDeadline(time.Time{})
	client := ssh.NewClient(cc, chans, reqs)
	m.mu.Lock()
	m.st.ConnectMs = float64(time.Since(start).Microseconds()) / 1000
	m.addLogLocked(fmt.Sprintf("[tunnel] authenticated to %s as %s (%s)", addr, s.User, string(cc.ServerVersion())))
	m.mu.Unlock()
	go func() {
		<-ctx.Done()
		_ = client.Close()
	}()

	// Ask for every forward; a refusal means the server doesn't allow (this) port forwarding.
	var lns []net.Listener
	for _, f := range s.Forwards {
		bind := strings.Trim(orAll(f.RemoteBind), "[]")
		ln, err := client.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(f.RemotePort)))
		if err != nil {
			msg := fmt.Sprintf("remote port forwarding failed for %s:%d: %v", bind, f.RemotePort, err)
			m.logf("[tunnel] %s", msg)
			m.setState(StateRefused, msg, refusedHint)
			m.notify("refused", "SSH tunnel: port forwarding refused", refusedHint)
			cancel()
			ran := time.Since(start)
			m.endRun(ran, "port forwarding refused by the SSH server")
			return ran, "port forwarding refused by the SSH server", false
		}
		lns = append(lns, ln)
		go m.serveForward(ctx, gen, ln, f, s.PassClientIP)
	}
	if savedKey {
		m.logf("[tunnel] the host key is remembered; later connections must present the same key")
	}
	// Round-trip check: an echo forward on the server (a Unix socket where the server
	// supports one, else the loopback check port), reached by opening a connection to it
	// through this SSH connection (see echo.go).
	var p *prober
	if s.Probe {
		eln, sock, lerr := m.listenEcho(ctx, client, s)
		if lerr != nil {
			msg := fmt.Sprintf("round-trip checks are off: the server refused the check port 127.0.0.1:%d: %v", s.CheckPort, lerr)
			m.logf("[tunnel] %s", msg)
			m.mu.Lock()
			m.st.Hint = "The tunnel works, but " + msg + ". Another program (or an older session) may hold that port on the server: pick a different tunnel check port, or wait a minute and reconnect."
			m.mu.Unlock()
		} else {
			lns = append(lns, eln)
			go serveEcho(eln)
			echoPort := 0
			network, target, via := "unix", sock, "echo through the tunnel (server Unix socket "+sock+")"
			if sock == "" {
				if a, ok := eln.Addr().(*net.TCPAddr); ok {
					echoPort = a.Port
				}
				network, target = "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(echoPort))
				via = fmt.Sprintf("echo through the tunnel (server loopback port %d)", echoPort)
			}
			p = &prober{port: echoPort}
			p.echo = func(ctx context.Context) (float64, error) {
				t0 := time.Now()
				c, err := dialWithTimeout(5*time.Second, func() (net.Conn, error) { return client.Dial(network, target) })
				if err != nil {
					if deniedErr(err) {
						return msSince(t0), errLocalDenied
					}
					return msSince(t0), err
				}
				return echoOnce(c, t0)
			}
			if f, ok := pickCheckForward(s.Forwards); ok {
				ct := checkTarget(f)
				p.caddy = func(ctx context.Context) error {
					c, err := dialWithTimeout(5*time.Second, func() (net.Conn, error) { return client.Dial("tcp", ct) })
					if err != nil {
						return fmt.Errorf("the check connection to %s on the server failed: %v", ct, err)
					}
					return caddyCheck(c, f.LocalPort)
				}
			}
			m.mu.Lock()
			m.st.EchoPort, m.st.EchoSocket, m.st.ProbeVia = echoPort, sock, via
			m.mu.Unlock()
		}
	}

	m.mu.Lock()
	m.st.State = StateConnected
	m.st.Since = time.Now()
	if p != nil || !s.Probe {
		m.st.Hint = ""
	}
	m.st.LastError = ""
	m.addLogLocked("[tunnel] connected; forwarding " + strings.Join(fwd, ", "))
	m.mu.Unlock()
	m.markUp(s, fwd)

	// Keep-alives: an answer to each is required; 3 missed in a row drop the connection.
	go func() {
		t := time.NewTicker(time.Duration(s.KeepAliveSec) * time.Second)
		defer t.Stop()
		missed := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			t0 := time.Now()
			res := make(chan error, 1)
			go func() { _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); res <- err }()
			select {
			case err := <-res:
				if err != nil {
					setReason("connection lost: " + err.Error())
					cancel()
					return
				}
				missed = 0
				m.mu.Lock()
				m.st.KeepAliveMs = float64(time.Since(t0).Microseconds()) / 1000
				m.mu.Unlock()
			case <-time.After(time.Duration(s.KeepAliveSec) * time.Second):
				missed++
				m.logf("[tunnel] keep-alive not answered (%d of 3)", missed)
				if missed >= 3 {
					setReason("keep-alive timed out (no answer from the server)")
					cancel()
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	// Server check: which ports the server really listens on (see preflight.go).
	remote := func(ctx context.Context, cmd string) (string, error) { return sessionOutput(ctx, client, cmd) }
	m.setRemote(remote)
	defer m.setRemote(nil)
	go m.runPreflight(ctx, s, gen, remote)

	probeStop := make(chan struct{})
	go m.probeLoop(s, gen, cancel, probeStop, setReason, p)

	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	var werr error
	select {
	case werr = <-done:
	case <-stop:
		setReason("stopped")
		cancel()
		werr = <-done
	case <-m.kick:
		setReason("restart requested")
		cancel()
		werr = <-done
	}
	close(probeStop)
	cancel()
	for _, ln := range lns {
		_ = ln.Close()
	}
	ran := time.Since(start)
	reasonMu.Lock()
	r := reason
	reasonMu.Unlock()
	if r == "" {
		r = "the SSH connection closed"
		if werr != nil && !errors.Is(werr, io.EOF) {
			r += ": " + werr.Error()
		}
	}
	m.endRun(ran, r)
	return ran, r, false
}

// serveForward accepts the connections the server sends down one forward.
func (m *Manager) serveForward(ctx context.Context, gen int, ln net.Listener, f models.TunnelForward, passIP bool) {
	var lastWarn time.Time
	pc := m.counter(f)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			local, err := net.DialTimeout("tcp", net.JoinHostPort(destHost(f), strconv.Itoa(f.LocalPort)), 5*time.Second)
			if err != nil {
				m.mu.Lock()
				if time.Since(lastWarn) > time.Minute {
					lastWarn = time.Now()
					m.addLogLocked(fmt.Sprintf("[tunnel] nothing answers on %s port %d (is Caddy running?): %v", destHost(f), f.LocalPort, err))
				}
				m.mu.Unlock()
				return
			}
			defer local.Close()
			src, _ := c.RemoteAddr().(*net.TCPAddr)
			dst, _ := c.LocalAddr().(*net.TCPAddr)
			sendIP := passIP && f.Loopback() && m.ProxyPorts != nil && m.ProxyPorts()[f.LocalPort]
			if sendIP {
				if err := writeProxyHeader(local, src, dst); err != nil {
					return
				}
			}
			m.mu.Lock()
			if m.gen == gen {
				m.st.ActiveConns++
				m.st.TotalConns++
				if src != nil && src.IP != nil && !src.IP.IsLoopback() {
					m.st.LastClientIP = src.IP.String()
					m.st.LastClientAt = time.Now()
				}
			}
			m.mu.Unlock()
			pc.conns.Add(1)
			pc.active.Add(1)
			defer pc.active.Add(-1)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(countWriter{local, &pc.in}, c)
				if tc, ok := local.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(countWriter{c, &pc.out}, local)
				if cw, ok := c.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}()
			// Either side closing ends the pair (or the tunnel going away).
			finished := make(chan struct{})
			go func() { wg.Wait(); close(finished) }()
			select {
			case <-finished:
			case <-ctx.Done():
				_ = c.Close()
				_ = local.Close()
				<-finished
			}
			m.mu.Lock()
			if m.gen == gen {
				m.st.ActiveConns--
			}
			m.mu.Unlock()
		}()
	}
}

// destHost is where a forward's connections go on this side.
func destHost(f models.TunnelForward) string {
	if f.DestHost == "" {
		return "127.0.0.1"
	}
	return strings.Trim(f.DestHost, "[]")
}

// sessionOutput runs one command on the server over its own session of the connection.
func sessionOutput(ctx context.Context, client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	type res struct {
		out []byte
		err error
	}
	ch := make(chan res, 1)
	go func() { o, e := sess.Output(cmd); ch <- res{o, e} }()
	select {
	case r := <-ch:
		return string(r.out), r.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// listenEcho asks the server for the echo forward. It tries a Unix socket first
// (OpenSSH streamlocal forwarding: no TCP port is taken on the server and only the SSH
// user can open it), and falls back to the loopback check port where the server can't
// (Windows OpenSSH, AllowStreamLocalForwarding no). sock is "" for the TCP fallback.
func (m *Manager) listenEcho(ctx context.Context, client *ssh.Client, s models.TunnelSettings) (ln net.Listener, sock string, err error) {
	path := echoSocketPath(s.User, s.CheckPort)
	// sshd doesn't remove a forwarded socket when the connection ends, and won't bind over
	// one: clear the one an earlier connection left (fails harmlessly without a shell).
	rctx, done := context.WithTimeout(ctx, 5*time.Second)
	_, _ = sessionOutput(rctx, client, "rm -f "+path)
	done()
	l, uerr := client.ListenUnix(path)
	if uerr == nil {
		return l, path, nil
	}
	m.logf("[tunnel] the server can't forward a Unix socket (%v); the health check uses loopback port %d", uerr, s.CheckPort)
	ln, err = client.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.CheckPort)))
	return ln, "", err
}

// ipPortsList is the sorted list of local ports that receive visitors' addresses.
func ipPortsList(p map[int]bool) []int {
	var out []int
	for k, v := range p {
		if v {
			out = append(out, k)
		}
	}
	sort.Ints(out)
	return out
}
