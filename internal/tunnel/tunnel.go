// Package tunnel keeps an SSH reverse tunnel open (like autossh): a remote host with a
// public address listens on Caddy's ports and sends each connection down the tunnel to the
// local Caddy. It uses OpenSSH's ssh, or PuTTY's plink.exe on Windows.
package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Cerothen/CMDdy/internal/logfile"
	"github.com/Cerothen/CMDdy/internal/models"
)

// States.
const (
	StateOff        = "off"
	StateConnecting = "connecting"
	StateConnected  = "connected"
	StateRetrying   = "retrying"
	StatePartial    = "partial" // an agent that is connected but could not open every port
	StateRefused    = "forwarding_refused"
	StateError      = "error"
	StateWaiting    = "waiting_for_caddy"
)

// LogLine is one line of the SSH client's output (or the manager's own notes).
type LogLine struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Probe is one check of the tunnel: a TCP connection to the remote port from here.
type Probe struct {
	Time time.Time `json:"time"`
	Port int       `json:"port"`
	Ms   float64   `json:"ms"`
	OK   bool      `json:"ok"`
}

// Failure is a connection that ended or failed.
type Failure struct {
	Time   time.Time `json:"time"`
	Reason string    `json:"reason"`
	Ran    float64   `json:"ran_sec"`
}

// Status is what the UI shows.
type Status struct {
	State        string    `json:"state"`
	Client       string    `json:"client"`
	ClientPath   string    `json:"client_path"`
	PID          int       `json:"pid"`
	Since        time.Time `json:"since,omitempty"`
	ConnectMs    float64   `json:"connect_ms"`
	Restarts     int       `json:"restarts"`
	LastError    string    `json:"last_error"`
	Hint         string    `json:"hint"`
	Failures     []Failure `json:"failures"`
	Probes       []Probe   `json:"probes"`
	ProbeAvgMs   float64   `json:"probe_avg_ms"`
	ProbeP95Ms   float64   `json:"probe_p95_ms"`
	ProbeLossPct float64   `json:"probe_loss_pct"`
	Logs         []LogLine `json:"logs"`
	Forwards     []string  `json:"forwards"`
	// Built-in client only.
	ActiveConns  int       `json:"active_conns"`
	TotalConns   int64     `json:"total_conns"`
	BytesIn      int64     `json:"bytes_in"`  // visitors → Caddy
	BytesOut     int64     `json:"bytes_out"` // Caddy → visitors
	KeepAliveMs  float64   `json:"keepalive_ms"`
	LastClientIP string    `json:"last_client_ip"`
	LastClientAt time.Time `json:"last_client_at,omitempty"`
	PassingIPs   bool      `json:"passing_ips"`
	IPPorts      []int     `json:"ip_ports"` // local ports that get the visitor's address
	// Round-trip check through the tunnel (see echo.go).
	EchoPort   int    `json:"echo_port"`   // server loopback port of the echo forward (the check port)
	EchoSocket string `json:"echo_socket"` // server Unix socket of the echo forward ("" = loopback port)
	// Preflight is the server-side check of the listening ports (see preflight.go).
	Preflight *Preflight `json:"preflight"`
	// Firewall is the check of the server's firewall rules (see firewall.go).
	Firewall *FirewallCheck `json:"firewall"`
	// Traffic per forwarded port (built-in client), and the total rate right now.
	Ports   []PortStatus `json:"ports"`
	RateIn  float64      `json:"rate_in"`
	RateOut float64      `json:"rate_out"`
	// Cipher preferred for this connection and why; socket tuning in use.
	Cipher    string `json:"cipher"`
	CipherWhy string `json:"cipher_why"`
	Socket    string `json:"socket"`
	// LatencyAlert is true while the round trip is above the alert threshold.
	LatencyAlert bool `json:"latency_alert"`
	// Agents are the WireGuard agents of this run (one for the SSH-controlled agent).
	Agents       []AgentStatus `json:"agents"`
	ProbeVia     string        `json:"probe_via"` // how checks run ("" = off)
	CaddyOK      bool          `json:"caddy_ok"`  // Caddy answered through the tunnel at the last check
	CaddyError   string        `json:"caddy_error"`
	CaddyChecked time.Time     `json:"caddy_checked,omitempty"`
}

// Manager supervises the tunnel.
type Manager struct {
	DataDir   string
	file      *logfile.Writer // nil or off: the log stays in memory only
	SSHPath   string          // config.yaml ssh_bin (empty = search)
	PlinkPath string          // config.yaml plink_bin (empty = <data>/plink.exe or PATH)
	Settings  func() models.TunnelSettings
	// SaveHostKey stores the server's fingerprint the first time plink sees it.
	SaveHostKey func(fp string)
	// Notify sends a notification; key tells events apart ("down", "down:ok", "refused",
	// "slow", "slow:ok", "connected"), a ":ok" key ends the event without it.
	Notify func(key, title, msg string)
	// Audit records state changes (connected, disconnected, down) in the audit history.
	Audit func(action, details string)
	// AdminPort is Caddy's admin API port; it is never forwarded.
	AdminPort int
	// Ready reports whether Caddy can take the forwarded connections (nil = ready). The
	// tunnel only connects when it is, and disconnects when Caddy stops listening, so the
	// public server never accepts connections that lead nowhere.
	Ready func(s models.TunnelSettings) error
	// Sink keeps the long-term traffic and check history (nil = none).
	Sink StatsSink
	// ProxyPorts returns the local ports where the running Caddy accepts a PROXY protocol
	// header from the tunnel (read from the applied Caddyfile).
	ProxyPorts func() map[int]bool
	// WG connects the WireGuard modes to the database and the agent builder.
	WG WGHooks

	mu        sync.Mutex
	st        Status
	cancel    context.CancelFunc
	kick      chan struct{}
	startedAt time.Time
	failRun   int
	out       outage
	gen       int
	done      chan struct{}
	remote    func(ctx context.Context, cmd string) (string, error) // runs a command on the server while connected
	ports     map[int]*portCounter
	lat       latencyWatch
	hosts     chan struct{} // closed when the served hostnames change (see HostsChanged)
	tries     map[int64]*agentTry
}

// New makes a manager.
func New(dataDir string) *Manager {
	return &Manager{DataDir: dataDir, kick: make(chan struct{}, 1), st: Status{State: StateOff}, done: make(chan struct{})}
}

// Dir is where the tunnel keeps its key and known_hosts files.
func (m *Manager) Dir() string { return filepath.Join(m.DataDir, "tunnel") }

func (m *Manager) logf(format string, a ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addLogLocked(fmt.Sprintf(format, a...))
}

func (m *Manager) addLogLocked(text string) {
	l := LogLine{Time: time.Now(), Text: text}
	m.st.Logs = append(m.st.Logs, l)
	m.file.Event(l.Time, "info", "", l.Text)
	if len(m.st.Logs) > 300 {
		m.st.Logs = m.st.Logs[len(m.st.Logs)-300:]
	}
}

// Status returns a copy of the current status.
func (m *Manager) Status() Status {
	var fwd []models.TunnelForward
	if m.Settings != nil {
		fwd = m.Settings().Forwards
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.st
	s.Logs = append([]LogLine{}, m.st.Logs...)
	s.Probes = append([]Probe{}, m.st.Probes...)
	s.Failures = append([]Failure{}, m.st.Failures...)
	s.Agents = append([]AgentStatus{}, m.st.Agents...)
	s.Ports = m.portStatusLocked(fwd)
	for _, p := range s.Ports {
		s.BytesIn += p.BytesIn
		s.BytesOut += p.BytesOut
	}
	if m.ProxyPorts != nil && (s.Client == "built-in" || strings.HasPrefix(s.Client, "WireGuard")) && s.PassingIPs {
		s.IPPorts = ipPortsList(m.ProxyPorts())
	}
	// Probe summary over the kept history.
	var ms []float64
	lost := 0
	for _, p := range s.Probes {
		if p.OK {
			ms = append(ms, p.Ms)
		} else {
			lost++
		}
	}
	if len(s.Probes) > 0 {
		s.ProbeLossPct = float64(lost) * 100 / float64(len(s.Probes))
	}
	if len(ms) > 0 {
		sum := 0.0
		for _, v := range ms {
			sum += v
		}
		s.ProbeAvgMs = sum / float64(len(ms))
		sort.Float64s(ms)
		s.ProbeP95Ms = ms[int(math.Ceil(float64(len(ms)-1)*0.95))]
	}
	return s
}

// Wait waits (up to d) for Run to stop the client after stop was closed.
func (m *Manager) Wait(d time.Duration) {
	select {
	case <-m.done:
	case <-time.After(d):
	}
}

// Restart drops the current connection and connects again with the current settings.
func (m *Manager) Restart() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Run supervises the tunnel until stop closes.
// waitReady holds the connection back until Caddy listens on every forwarded local port.
// It returns false when it gave up waiting (stop, restart, or settings to re-read).
func (m *Manager) waitReady(s models.TunnelSettings, stop <-chan struct{}) bool {
	if m.Ready == nil {
		return true
	}
	logged := ""
	for i := 0; ; i++ {
		err := m.Ready(s)
		if err == nil {
			if logged != "" {
				m.logf("[tunnel] Caddy is ready; connecting")
			}
			return true
		}
		if err.Error() != logged {
			logged = err.Error()
			m.mu.Lock()
			m.st.State = StateWaiting
			m.st.Hint = "Waiting for Caddy before connecting: " + err.Error() + ". The tunnel starts by itself once Caddy is running with this configuration."
			m.st.LastError = ""
			m.addLogLocked("[tunnel] waiting for Caddy: " + err.Error())
			m.mu.Unlock()
		}
		select {
		case <-stop:
			return false
		case <-m.kick:
			return false
		case <-time.After(3 * time.Second):
		}
		if i%10 == 9 {
			return false // re-read the settings now and then
		}
	}
}

func (m *Manager) Run(stop <-chan struct{}) {
	defer close(m.done)
	go m.sampler(stop)
	backoff := 0
	for {
		select {
		case <-stop:
			m.setState(StateOff, "", "")
			return
		default:
		}
		s := m.Settings()
		if !s.WireGuard() {
			s.Forwards = tcpForwards(s.Forwards) // SSH carries TCP only
		}
		needHost := s.Client != models.TunnelWGAgent
		if !s.Enabled || (needHost && strings.TrimSpace(s.Host) == "") || len(s.Forwards) == 0 {
			m.setState(StateOff, "", "")
			select {
			case <-stop:
				return
			case <-m.kick:
			case <-time.After(10 * time.Second):
			}
			continue
		}
		if !m.waitReady(s, stop) {
			continue // stopped, settings changed or restart requested: re-read settings
		}
		var ran time.Duration
		var reason string
		var quick bool
		switch {
		case s.External():
			ran, reason, quick = m.runOnce(s, stop)
		case s.Client == models.TunnelWGSSH:
			ran, reason, quick = m.runWGSSH(s, stop)
		case s.Client == models.TunnelWGAgent:
			ran, reason, quick = m.runWGAgents(s, stop)
		default:
			ran, reason, quick = m.runBuiltin(s, stop)
		}
		select {
		case <-stop:
			m.setState(StateOff, "", "")
			return
		default:
		}
		if reason == "restart requested" {
			backoff = 0
			continue
		}
		if !userStop(reason) {
			m.markDown(s, reason)
		}
		if ran > 2*time.Minute {
			backoff = 0
		}
		delay := time.Duration(s.RetrySec) * time.Second << min(backoff, 4)
		if delay > 2*time.Minute {
			delay = 2 * time.Minute
		}
		if quick {
			delay = time.Second
		}
		backoff++
		m.mu.Lock()
		m.st.Restarts++
		if m.st.State != StateRefused && m.st.State != StateError {
			m.st.State = StateRetrying
		}
		m.addLogLocked(fmt.Sprintf("[tunnel] reconnecting in %s", delay.Round(time.Second)))
		m.mu.Unlock()
		select {
		case <-stop:
			m.setState(StateOff, "", "")
			return
		case <-m.kick:
			backoff = 0
		case <-time.After(delay):
		}
	}
}

func (m *Manager) setState(state, errText, hint string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.st.State = state
	if errText != "" || state == StateOff {
		m.st.LastError = errText
	}
	if hint != "" || state == StateOff || state == StateConnected {
		m.st.Hint = hint
	}
	if state == StateOff {
		m.st.PID = 0
		m.st.Since = time.Time{}
		m.clearOutageLocked()
	}
}

// tcpForwards drops UDP forwards.
func tcpForwards(fs []models.TunnelForward) []models.TunnelForward {
	out := make([]models.TunnelForward, 0, len(fs))
	for _, f := range fs {
		if f.Protocol != "udp" {
			out = append(out, f)
		}
	}
	return out
}

// ClientsAvailable reports which separate SSH programs can be found.
func (m *Manager) ClientsAvailable() map[string]bool {
	_, _, e1 := m.clientFor(models.TunnelOpenSSH)
	_, _, e2 := m.clientFor(models.TunnelPlink)
	return map[string]bool{models.TunnelOpenSSH: e1 == nil, models.TunnelPlink: e2 == nil}
}

// clientFor finds the SSH program for a client choice: plink or OpenSSH by name, or for
// the old "system" choice plink.exe on Windows when present, otherwise OpenSSH.
func (m *Manager) clientFor(choice string) (kind, path string, err error) {
	if choice == models.TunnelPlink {
		for _, p := range []string{m.PlinkPath, filepath.Join(m.DataDir, "plink.exe"), filepath.Join(m.DataDir, "plink")} {
			if p != "" {
				if _, e := os.Stat(p); e == nil {
					return "plink", p, nil
				}
			}
		}
		for _, n := range []string{"plink.exe", "plink"} {
			if p, e := exec.LookPath(n); e == nil {
				return "plink", p, nil
			}
		}
		return "", "", fmt.Errorf("plink was not found: put PuTTY's plink in the data directory or set plink_bin in config.yaml")
	}
	if runtime.GOOS == "windows" && choice != models.TunnelOpenSSH {
		for _, p := range []string{m.PlinkPath, filepath.Join(m.DataDir, "plink.exe")} {
			if p != "" {
				if _, e := os.Stat(p); e == nil {
					return "plink", p, nil
				}
			}
		}
		if p, e := exec.LookPath("plink.exe"); e == nil {
			return "plink", p, nil
		}
	}
	for _, p := range []string{m.SSHPath} {
		if p != "" {
			if _, e := os.Stat(p); e == nil {
				return "ssh", p, nil
			}
		}
	}
	if p, e := exec.LookPath("ssh"); e == nil {
		return "ssh", p, nil
	}
	if runtime.GOOS == "windows" {
		return "", "", fmt.Errorf("no SSH client found: put PuTTY's plink.exe in the data directory (or set plink_bin in config.yaml)")
	}
	return "", "", fmt.Errorf("no ssh client found: install OpenSSH (ssh) or set ssh_bin in config.yaml")
}

// withExtraForwards adds forwards before the host argument (after "--" for OpenSSH).
func withExtraForwards(kind string, args, extra []string) []string {
	if len(args) == 0 {
		return args
	}
	cut := len(args) - 1
	if kind != "plink" && cut > 0 && args[cut-1] == "--" {
		cut--
	}
	out := append([]string{}, args[:cut]...)
	out = append(out, extra...)
	return append(out, args[cut:]...)
}

func forwardSpec(f models.TunnelForward) string {
	bind := strings.TrimSpace(f.RemoteBind)
	dest := f.DestHost
	if dest == "" {
		dest = "127.0.0.1"
	} else if strings.Contains(dest, ":") {
		dest = "[" + dest + "]"
	}
	spec := fmt.Sprintf("%d:%s:%d", f.RemotePort, dest, f.LocalPort)
	if bind != "" {
		if strings.Contains(bind, ":") && !strings.HasPrefix(bind, "[") {
			bind = "[" + bind + "]"
		}
		spec = bind + ":" + spec
	}
	return spec
}

// args builds the client's command line. Secrets are not put on the command line for
// OpenSSH (the password goes through SSH_ASKPASS); plink only takes a password with -pw.
func (m *Manager) args(kind string, s models.TunnelSettings) ([]string, []string, error) {
	var args, env []string
	switch kind {
	case "plink":
		args = []string{"-ssh", "-batch", "-N", "-v", "-P", strconv.Itoa(s.Port), "-l", s.User}
		if s.Auth == "password" {
			args = append(args, "-pw", s.Password)
		} else {
			args = append(args, "-i", s.KeyFile)
		}
		if s.HostKey != "" {
			args = append(args, "-hostkey", s.HostKey)
		}
		for _, f := range s.Forwards {
			args = append(args, "-R", forwardSpec(f))
		}
		args = append(args, s.Host)
	default:
		_ = os.MkdirAll(m.Dir(), 0o700)
		known := filepath.Join(m.Dir(), "known_hosts")
		args = []string{"-N", "-T",
			"-p", strconv.Itoa(s.Port), "-l", s.User,
			"-o", "ExitOnForwardFailure=yes",
			"-o", "ServerAliveInterval=" + strconv.Itoa(s.KeepAliveSec),
			"-o", "ServerAliveCountMax=3",
			"-o", "TCPKeepAlive=yes",
			"-o", "ConnectTimeout=20",
			"-o", "UserKnownHostsFile=" + known,
			"-o", "StrictHostKeyChecking=accept-new",
			"-o", "LogLevel=VERBOSE",
			"-F", os.DevNull, // ignore the user's ~/.ssh/config
		}
		if cl, _, _ := cipherOrder(s.Cipher); len(cl) > 0 {
			args = append(args, "-o", "Ciphers="+strings.Join(cl, ","))
		}
		if s.Auth == "password" {
			exe, err := os.Executable()
			if err != nil {
				return nil, nil, err
			}
			args = append(args, "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1")
			env = append(env, "SSH_ASKPASS="+exe, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0", "CC_SSH_ASKPASS=1", "CC_SSH_SECRET="+s.Password)
		} else {
			args = append(args, "-i", s.KeyFile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey")
		}
		for _, f := range s.Forwards {
			args = append(args, "-R", forwardSpec(f))
		}
		args = append(args, "--", s.Host)
	}
	return args, env, nil
}

var (
	reFingerprint = regexp.MustCompile(`(?i)(SHA256:[A-Za-z0-9+/=]+|(?:[0-9a-f]{2}:){15}[0-9a-f]{2})`)
	reForwardFail = regexp.MustCompile(`(?i)(remote port forwarding failed|forwarding .*refused|administratively prohibited|remote port forwarding from .* refused)`)
)

const refusedHint = "The SSH server refused the port forward. On the remote host set AllowTcpForwarding yes " +
	"(or remote) and GatewayPorts clientspecified (or yes) in /etc/ssh/sshd_config and restart sshd. " +
	"Ports below 1024 can only be opened by root: log in as root, or forward a higher port (e.g. 8443) and redirect it with the firewall. " +
	"A port another program already uses on the remote host is also refused."

// runOnce starts the client and waits until it exits (or is stopped/restarted).
func (m *Manager) runOnce(s models.TunnelSettings, stop <-chan struct{}) (time.Duration, string, bool) {
	kind, path, err := m.clientFor(s.Client)
	if err != nil {
		m.setState(StateError, err.Error(), "")
		m.logf("[tunnel] %v", err)
		return 0, err.Error(), false
	}
	if s.Auth == "key" {
		if _, e := os.Stat(s.KeyFile); e != nil {
			msg := "the SSH key file was not found: " + s.KeyFile
			m.setState(StateError, msg, "Paste the private key in the tunnel settings, or give the path of a key file.")
			return 0, msg, false
		}
		if kind == "plink" && !strings.HasSuffix(strings.ToLower(s.KeyFile), ".ppk") {
			m.logf("[tunnel] plink needs a PuTTY .ppk key; convert an OpenSSH key with PuTTYgen (Conversions > Import key, then Save private key)")
		}
	}
	args, env, err := m.args(kind, s)
	if err != nil {
		m.setState(StateError, err.Error(), "")
		return 0, err.Error(), false
	}
	// Round-trip check: an echo service here, reached through an extra remote forward on
	// the server's loopback and a local forward to it (see echo.go).
	var localDenied atomic.Bool
	var p *prober
	echoPort := 0
	if s.Probe {
		if eln, e := net.Listen("tcp", "127.0.0.1:0"); e == nil {
			defer eln.Close()
			go serveEcho(eln)
			echoPort = s.CheckPort
			lp := freeLocalPort()
			extra := []string{"-R", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", echoPort, eln.Addr().(*net.TCPAddr).Port),
				"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", lp, echoPort)}
			p = &prober{port: echoPort}
			p.echo = func(ctx context.Context) (float64, error) {
				t0 := time.Now()
				c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(lp), 5*time.Second)
				if err != nil {
					return msSince(t0), err
				}
				ms, err := echoOnce(c, t0)
				if err != nil && localDenied.Load() {
					return ms, errLocalDenied
				}
				return ms, err
			}
			if f, ok := pickCheckForward(s.Forwards); ok {
				cp := freeLocalPort()
				extra = append(extra, "-L", fmt.Sprintf("127.0.0.1:%d:%s", cp, checkTarget(f)))
				p.caddy = func(ctx context.Context) error {
					c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(cp), 5*time.Second)
					if err != nil {
						return err
					}
					return caddyCheck(c, f.LocalPort)
				}
			}
			args = withExtraForwards(kind, args, extra)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = nil
	hideWindow(cmd)
	out, _ := cmd.StdoutPipe()
	errp, _ := cmd.StderrPipe()
	start := time.Now()
	if err := cmd.Start(); err != nil {
		cancel()
		m.setState(StateError, "start "+kind+": "+err.Error(), "")
		return 0, err.Error(), false
	}
	var fwd []string
	for _, f := range s.Forwards {
		fwd = append(fwd, fmt.Sprintf("%s:%d → 127.0.0.1:%d", orAll(f.RemoteBind), f.RemotePort, f.LocalPort))
	}
	m.mu.Lock()
	m.gen++
	gen := m.gen
	m.cancel = cancel
	m.startedAt = start
	m.failRun = 0
	m.st.State = StateConnecting
	m.st.Client, m.st.ClientPath, m.st.PID = kind, path, cmd.Process.Pid
	m.st.Forwards = fwd
	m.st.Since = time.Time{}
	m.st.EchoPort, m.st.EchoSocket = echoPort, ""
	m.st.Preflight, m.st.Firewall = nil, nil
	m.st.Socket = "TCP keep-alive (OpenSSH TCPKeepAlive)"
	if kind == "plink" {
		m.st.Cipher, m.st.CipherWhy = "", "plink uses its own cipher order"
	} else {
		_, m.st.Cipher, m.st.CipherWhy = cipherOrder(s.Cipher)
	}
	m.st.ProbeVia = ""
	if p != nil {
		m.st.ProbeVia = fmt.Sprintf("echo through the tunnel (server loopback port %d)", echoPort)
	}
	m.addLogLocked(fmt.Sprintf("[tunnel] starting %s to %s@%s:%d (%s)", kind, s.User, s.Host, s.Port, strings.Join(fwd, ", ")))
	m.mu.Unlock()

	var reasonMu sync.Mutex
	reason := ""
	quick := false
	setReason := func(r string) {
		reasonMu.Lock()
		if reason == "" {
			reason = r
		}
		reasonMu.Unlock()
	}
	scan := func(r io.Reader) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 64*1024)
		pendingFP := false
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			m.mu.Lock()
			m.addLogLocked(redact(line, s.Password))
			m.mu.Unlock()
			low := strings.ToLower(line)
			if strings.Contains(low, "open failed") {
				// A local (-L) forward used by the round-trip check was refused: not a
				// problem with the published ports.
				if strings.Contains(low, "prohibited") {
					localDenied.Store(true)
				}
				continue
			}
			switch {
			case strings.Contains(low, "authenticated to") || strings.Contains(low, "access granted"):
				m.mu.Lock()
				if m.gen == gen {
					m.st.ConnectMs = float64(time.Since(start).Microseconds()) / 1000
				}
				m.mu.Unlock()
			case reForwardFail.MatchString(line):
				setReason("port forwarding refused by the SSH server")
				hint := refusedHint
				if echoPort > 0 && strings.Contains(line, " "+strconv.Itoa(echoPort)) {
					hint = fmt.Sprintf("The server refused the tunnel check port 127.0.0.1:%d. Another program (or an older session that hasn't closed yet) may hold it on the server: pick a different tunnel check port in the settings, or wait a minute.", echoPort)
				}
				m.setState(StateRefused, line, hint)
				m.notify("refused", "SSH tunnel: port forwarding refused", hint)
				if kind == "plink" {
					cancel() // plink keeps running without the forward
				}
			case strings.Contains(low, "permission denied") || strings.Contains(low, "access denied") || strings.Contains(low, "no supported authentication methods"):
				setReason("authentication failed")
				m.setState(StateError, line, "Check the user name and the key or password. For key login the public key must be in ~/.ssh/authorized_keys of that user on the remote host.")
			case strings.Contains(low, "host key verification failed") || strings.Contains(low, "remote host identification has changed") || strings.Contains(low, "host key does not match"):
				setReason("host key changed")
				m.setState(StateError, line, "The remote host's key is not the one seen before. If the server was reinstalled, clear the remembered host key in the tunnel settings; otherwise someone may be intercepting the connection.")
			case kind == "plink" && (strings.Contains(low, "not cached") || strings.Contains(low, "fingerprint is")):
				pendingFP = true
			case strings.Contains(low, "could not resolve") || strings.Contains(low, "connection refused") || strings.Contains(low, "timed out") || strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host"):
				setReason("cannot reach the SSH server")
				m.setState(StateError, line, "Check the remote host name and SSH port, and that the remote firewall allows SSH.")
			}
			if pendingFP && s.HostKey == "" {
				if fp := reFingerprint.FindString(line); fp != "" && m.SaveHostKey != nil {
					m.SaveHostKey(fp)
					m.logf("[tunnel] remembered the server's host key %s (first connection)", fp)
					setReason("host key saved")
					quick = true
					pendingFP = false
				}
			}
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); scan(out) }()
	go func() { defer wg.Done(); scan(errp) }()

	// Connected: the client is still running a few seconds after starting (ssh exits at once
	// when a forward fails because of ExitOnForwardFailure).
	upTimer := time.AfterFunc(5*time.Second, func() {
		m.mu.Lock()
		if m.gen == gen && (m.st.State == StateConnecting || m.st.State == StateRetrying) {
			m.st.State = StateConnected
			m.st.Since = time.Now()
			m.st.Hint = ""
			m.st.LastError = ""
			if m.st.ConnectMs == 0 {
				m.st.ConnectMs = float64(time.Since(start).Microseconds()) / 1000
			}
			m.addLogLocked("[tunnel] connected; forwarding " + strings.Join(fwd, ", "))
			m.mu.Unlock()
			m.markUp(s, fwd)
			return
		}
		m.mu.Unlock()
	})
	defer upTimer.Stop()

	// Server check over a second SSH connection with the same login (see preflight.go).
	remote := func(ctx context.Context, rc string) (string, error) { return m.execRemote(ctx, kind, path, s, rc) }
	m.setRemote(remote)
	defer m.setRemote(nil)
	go m.runPreflight(ctx, s, gen, remote)

	probeStop := make(chan struct{})
	go m.probeLoop(s, gen, cancel, probeStop, setReason, p)

	done := make(chan error, 1)
	go func() { wg.Wait(); done <- cmd.Wait() }()
	var werr error
	select {
	case werr = <-done:
	case <-stop:
		cancel()
		werr = <-done
		setReason("stopped")
	case <-m.kick:
		setReason("restart requested")
		cancel()
		werr = <-done
	}
	close(probeStop)
	cancel()
	ran := time.Since(start)
	reasonMu.Lock()
	r := reason
	reasonMu.Unlock()
	if r == "" {
		r = "the SSH client exited"
		if werr != nil {
			r += ": " + werr.Error()
		}
	}
	m.endRun(ran, r)
	return ran, r, quick
}

// endRun records a finished connection (failure list, state, log).
func (m *Manager) endRun(ran time.Duration, r string) {
	m.mu.Lock()
	m.st.PID = 0
	m.st.Since = time.Time{}
	if !userStop(r) {
		m.st.Failures = append(m.st.Failures, Failure{Time: time.Now(), Reason: r, Ran: ran.Seconds()})
	}
	if len(m.st.Failures) > 30 {
		m.st.Failures = m.st.Failures[len(m.st.Failures)-30:]
	}
	if m.st.State == StateConnected || m.st.State == StateConnecting {
		m.st.State = StateRetrying
		if m.st.LastError == "" {
			m.st.LastError = r
		}
	}
	m.addLogLocked("[tunnel] disconnected: " + r)
	m.mu.Unlock()
}

// probeLoop checks the tunnel every ProbeSec seconds with an echo that goes through the
// tunnel and back (see echo.go), and separately whether Caddy answers through it. After
// ProbeFailures failed echoes in a row the connection is restarted, like autossh.
func (m *Manager) probeLoop(s models.TunnelSettings, gen int, cancel context.CancelFunc, stop <-chan struct{}, setReason func(string), p *prober) {
	checks := s.Probe && p != nil
	if !checks && m.Ready == nil {
		return
	}
	ctx, done := context.WithCancel(context.Background())
	defer done()
	go func() { <-stop; done() }()
	t := time.NewTicker(time.Duration(s.ProbeSec) * time.Second)
	defer t.Stop()
	first := time.After(3 * time.Second)
	notReady := 0
	for {
		select {
		case <-stop:
			return
		case <-first:
		case <-t.C:
		}
		m.mu.Lock()
		up := m.gen == gen && m.st.State == StateConnected
		m.mu.Unlock()
		if !up {
			continue
		}
		if m.Ready != nil {
			if rerr := m.Ready(s); rerr != nil {
				notReady++
				if notReady >= 2 {
					setReason("Caddy stopped listening (" + rerr.Error() + "); waiting for it")
					cancel()
					return
				}
				continue
			}
			notReady = 0
		}
		if !checks || !m.preflightPassed() {
			continue
		}
		ms, err := p.echo(ctx)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errLocalDenied) {
			m.mu.Lock()
			m.st.ProbeVia = "keep-alive only"
			m.st.Hint = "Round-trip checks are off: " + err.Error() + ". Set AllowTcpForwarding yes in the server's sshd_config to turn them on; until then the SSH keep-alives watch the connection."
			m.addLogLocked("[tunnel] " + m.st.Hint)
			m.mu.Unlock()
			return
		}
		ok := err == nil
		var cerr error
		checked := false
		if ok && p.caddy != nil {
			cerr, checked = p.caddy(ctx), true
		}
		if m.Sink != nil {
			m.Sink.TunnelCheck(ok, ms)
		}
		alert := 0
		m.mu.Lock()
		if ok {
			alert = m.lat.observe(ms, s.LatencyAlertMs)
			m.st.LatencyAlert = m.lat.alerting
		}
		m.st.Probes = append(m.st.Probes, Probe{Time: time.Now(), Port: p.port, Ms: ms, OK: ok})
		if len(m.st.Probes) > 240 {
			m.st.Probes = m.st.Probes[len(m.st.Probes)-240:]
		}
		if checked {
			m.st.CaddyChecked = time.Now()
			m.st.CaddyOK = cerr == nil
			m.st.CaddyError = ""
			if cerr != nil {
				m.st.CaddyError = cerr.Error()
			}
		}
		if alert > 0 {
			m.addLogLocked(fmt.Sprintf("[tunnel] round trip above %d ms for 5 checks in a row (last %.1f ms)", s.LatencyAlertMs, ms))
		} else if alert < 0 {
			m.addLogLocked(fmt.Sprintf("[tunnel] round trip back under %d ms", s.LatencyAlertMs))
		}
		if ok {
			m.failRun = 0
			if strings.HasPrefix(m.st.Hint, "The tunnel check") {
				m.st.Hint = ""
			}
			if cerr != nil {
				if !strings.HasPrefix(m.st.Hint, "The tunnel works") {
					m.addLogLocked("[tunnel] the tunnel works, but " + cerr.Error())
				}
				m.st.Hint = "The tunnel works, but " + cerr.Error()
			} else if strings.HasPrefix(m.st.Hint, "The tunnel works") {
				m.st.Hint = ""
			}
			m.mu.Unlock()
			switch {
			case alert > 0:
				m.notify("slow", "SSH tunnel: slow round trip", fmt.Sprintf("The round trip through the SSH tunnel to %s has been above %d ms for 5 checks in a row (last %.1f ms).", s.Host, s.LatencyAlertMs, ms))
			case alert < 0:
				m.notify("slow:ok", "SSH tunnel: round trip back to normal", fmt.Sprintf("The round trip through the SSH tunnel to %s is back under %d ms (last %.1f ms).", s.Host, s.LatencyAlertMs, ms))
			}
			continue
		}
		m.failRun++
		n := m.failRun
		if n == 1 {
			m.st.Hint = "The tunnel check didn't come back: " + err.Error() + ". The connection is restarted if this repeats."
		}
		m.addLogLocked(fmt.Sprintf("[tunnel] round-trip check failed (%d in a row): %v", n, err))
		m.mu.Unlock()
		if n >= s.ProbeFailures {
			setReason(fmt.Sprintf("not responding (%d round-trip checks failed)", n))
			cancel()
			return
		}
	}
}

func (m *Manager) notify(key, title, msg string) {
	if m.Notify != nil {
		m.Notify(key, title, msg)
	}
}

func orAll(b string) string {
	if strings.TrimSpace(b) == "" {
		return "localhost"
	}
	return b
}

func redact(line, secret string) string {
	if secret != "" && strings.Contains(line, secret) {
		return strings.ReplaceAll(line, secret, "********")
	}
	return line
}

// AskPass is called when CMDdy runs as OpenSSH's SSH_ASKPASS helper: it prints
// the tunnel password (passed in the environment of the ssh process only) and exits.
func AskPass() bool {
	if os.Getenv("CC_SSH_ASKPASS") != "1" {
		return false
	}
	prompt := strings.ToLower(strings.Join(os.Args[1:], " "))
	if strings.Contains(prompt, "yes/no") || strings.Contains(prompt, "fingerprint") {
		fmt.Println("no")
		return true
	}
	fmt.Println(os.Getenv("CC_SSH_SECRET"))
	return true
}

func (m *Manager) setRemote(f func(ctx context.Context, cmd string) (string, error)) {
	m.mu.Lock()
	m.remote = f
	m.mu.Unlock()
}

// ErrNotConnected is returned by RunRemote while the tunnel is not connected.
var ErrNotConnected = errors.New("the SSH tunnel is not connected")

// RunRemote runs one shell command on the tunnel's server (with the tunnel's login)
// and returns its output. It works only while the tunnel is connected.
func (m *Manager) RunRemote(ctx context.Context, command string) (string, error) {
	m.mu.Lock()
	f, state := m.remote, m.st.State
	m.mu.Unlock()
	if f == nil || state != StateConnected {
		return "", ErrNotConnected
	}
	return f(ctx, command)
}

// execRemote runs one command on the server with the system client (a separate SSH
// connection with the same login and no forwards) and returns its output.
func (m *Manager) execRemote(ctx context.Context, kind, path string, s models.TunnelSettings, command string) (string, error) {
	s2 := s
	s2.Forwards = nil
	args, env, err := m.args(kind, s2)
	if err != nil {
		return "", err
	}
	var a []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-N":
			continue
		case args[i] == "-o" && i+1 < len(args) && strings.HasPrefix(args[i+1], "ExitOnForwardFailure"):
			i++
			continue
		}
		a = append(a, args[i])
	}
	a = append(a, command)
	cmd := exec.CommandContext(ctx, path, a...)
	cmd.Env = append(os.Environ(), env...)
	hideWindow(cmd)
	out, err := cmd.Output()
	return string(out), err
}
