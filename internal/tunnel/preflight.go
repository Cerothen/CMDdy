package tunnel

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// The preflight runs once the tunnel is up: a short shell script on the SSH server lists
// the TCP ports it listens on (ss, or netstat, /proc/net/tcp or lsof when ss is missing;
// netstat under cmd on a Windows server without sh)
// and the GatewayPorts/AllowTcpForwarding lines of sshd_config. Each forwarded port must
// listen where it was asked to: a forward bound to 0.0.0.0 (or a public address) that
// only listens on the server's loopback can't be reached by visitors, which is what
// happens when sshd has no GatewayPorts setting. Only the tunnel check port is meant to be
// loopback-only. The round-trip health checks start once the preflight passes.

// Preflight states.
const (
	PreflightRunning     = "running"
	PreflightOK          = "ok"
	PreflightWarning     = "warning"
	PreflightUnavailable = "unavailable"
)

// PreflightItem is the verdict for one forwarded port.
type PreflightItem struct {
	Port    int      `json:"port"`
	Bind    string   `json:"bind"`  // the address asked for
	Found   []string `json:"found"` // addresses the server listens on for that port
	OK      bool     `json:"ok"`
	Problem string   `json:"problem"`
	Check   bool     `json:"check"` // the tunnel check port (loopback only by design)
}

// Preflight is the result of the server-side check.
type Preflight struct {
	Time   time.Time       `json:"time"`
	State  string          `json:"state"`
	Tool   string          `json:"tool"` // ss, netstat, lsof, proc, netstat-win
	Items  []PreflightItem `json:"items"`
	Fixes  []string        `json:"fixes"`
	Note   string          `json:"note"`
	SSHD   []string        `json:"sshd"` // GatewayPorts / AllowTcpForwarding lines found
	Checks bool            `json:"checks"`
}

// preflightScript runs under sh on the server. Each tool is looked up before it is used.
// It has no single quotes, so it can be wrapped in sh -c '...'.
const preflightScript = `export LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"; echo "@@cmddy-preflight"
if command -v ss >/dev/null 2>&1; then echo "@@tool ss"; ss -ltnH 2>/dev/null || ss -ltn
elif command -v netstat >/dev/null 2>&1; then echo "@@tool netstat"; netstat -an 2>/dev/null
elif [ -r /proc/net/tcp ]; then echo "@@tool proc"; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null
elif command -v lsof >/dev/null 2>&1; then echo "@@tool lsof"; lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null
else echo "@@tool none"; fi
echo "@@sshd"
cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -iE "^[[:space:]]*(GatewayPorts|AllowTcpForwarding)[[:space:]]"
if command -v sshd >/dev/null 2>&1; then sshd -T 2>/dev/null | grep -iE "^(gatewayports|allowtcpforwarding) " | sed "s/^/effective: /"; fi
echo "@@end"`

// preflightCommand is the command sent to the server.
func preflightCommand() string { return "sh -c '" + preflightScript + "'" }

// windowsPreflightCommand is sent when the server has no sh (Windows OpenSSH, whose
// default shell is cmd.exe or PowerShell; both can start cmd /c). It has no quotes
// inside, so either shell passes it to cmd unchanged.
const windowsPreflightCommand = `cmd /c "echo @@cmddy-preflight& echo @@tool netstat-win& netstat -an& echo @@sshd& ` +
	`findstr /i /c:GatewayPorts /c:AllowTcpForwarding %ProgramData%\ssh\sshd_config& echo @@end"`

type listener struct {
	addr string
	port int
}

// parseHostPort reads "addr:port", "[v6]:port", "*:port", ":::port" or BSD "addr.port".
func parseHostPort(tok string) (string, int, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", 0, false
	}
	digits := func(s string) (int, bool) {
		if s == "" {
			return 0, false
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return 0, false
			}
		}
		n, err := strconv.Atoi(s)
		return n, err == nil && n > 0 && n <= 65535
	}
	clean := func(a string) string {
		a = strings.Trim(a, "[]")
		if i := strings.IndexByte(a, '%'); i >= 0 {
			a = a[:i]
		}
		return a
	}
	if i := strings.LastIndex(tok, ":"); i >= 0 {
		if p, ok := digits(tok[i+1:]); ok {
			return clean(tok[:i]), p, true
		}
	}
	if i := strings.LastIndex(tok, "."); i >= 0 {
		if p, ok := digits(tok[i+1:]); ok {
			a := clean(tok[:i])
			if a == "*" || net.ParseIP(a) != nil {
				return a, p, true
			}
		}
	}
	return "", 0, false
}

// parseProcAddr decodes a /proc/net/tcp{,6} "HEX:PORT" address.
func parseProcAddr(tok string) (string, int, bool) {
	h, ps, ok := strings.Cut(tok, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(ps, 16, 16)
	if err != nil {
		return "", 0, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return "", 0, false
	}
	ip := make(net.IP, len(b))
	for i := 0; i < len(b); i += 4 { // each 32-bit word is little-endian
		ip[i], ip[i+1], ip[i+2], ip[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return ip.String(), int(port), true
}

// parsePreflight reads the script's output.
func parsePreflight(out string) (tool string, ls []listener, sshd []string, ran bool) {
	section := ""
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "@@cmddy-preflight":
			ran = true
			continue
		case strings.HasPrefix(line, "@@tool "):
			tool = strings.TrimSpace(strings.TrimPrefix(line, "@@tool "))
			section = "tool"
			continue
		case line == "@@sshd":
			section = "sshd"
			continue
		case line == "@@end":
			section = ""
			continue
		}
		if line == "" {
			continue
		}
		if section == "sshd" {
			if tool != "netstat-win" || !strings.HasPrefix(line, "#") {
				sshd = append(sshd, line)
			}
			continue
		}
		if section != "tool" {
			continue
		}
		f := strings.Fields(line)
		switch tool {
		case "netstat-win":
			// "  TCP    0.0.0.0:443    0.0.0.0:0    LISTENING"
			if len(f) >= 4 && strings.EqualFold(f[0], "TCP") && f[len(f)-1] == "LISTENING" {
				if a, p, ok := parseHostPort(f[1]); ok {
					ls = append(ls, listener{a, p})
				}
			}
		case "proc":
			if len(f) > 3 && f[3] == "0A" {
				if a, p, ok := parseProcAddr(f[1]); ok {
					ls = append(ls, listener{a, p})
				}
			}
		default:
			if !strings.Contains(line, "LISTEN") || strings.Contains(line, "LISTENING") {
				continue
			}
			if tool == "netstat" && (len(f) == 0 || !strings.HasPrefix(strings.ToLower(f[0]), "tcp")) {
				continue
			}
			for _, t := range f {
				if a, p, ok := parseHostPort(t); ok {
					ls = append(ls, listener{a, p})
					break
				}
			}
		}
	}
	return
}

func isWildcard(a string) bool {
	switch a {
	case "", "*", "0.0.0.0", "::":
		return true
	}
	return false
}

func isLoopbackAddr(a string) bool {
	if strings.EqualFold(a, "localhost") {
		return true
	}
	ip := net.ParseIP(a)
	return ip != nil && ip.IsLoopback()
}

// wantsPublic reports whether a forward's bind address is meant to be reachable from
// other machines.
func wantsPublic(bind string) bool {
	b := strings.Trim(strings.TrimSpace(bind), "[]")
	return b != "" && !isLoopbackAddr(b)
}

// evaluatePreflight turns the listening sockets into verdicts and fixes.
func evaluatePreflight(s models.TunnelSettings, tool string, ls []listener, sshd []string) Preflight {
	pf := Preflight{Time: time.Now(), Tool: tool, SSHD: sshd, State: PreflightOK}
	byPort := map[int][]string{}
	for _, l := range ls {
		a := l.addr
		if a == "" {
			a = "*"
		}
		dup := false
		for _, x := range byPort[l.port] {
			if x == a {
				dup = true
			}
		}
		if !dup {
			byPort[l.port] = append(byPort[l.port], a)
		}
	}
	gw, missing := false, false
	for _, f := range s.Forwards {
		bind := strings.Trim(strings.TrimSpace(f.RemoteBind), "[]")
		it := PreflightItem{Port: f.RemotePort, Bind: orAll(f.RemoteBind), Found: byPort[f.RemotePort]}
		pub, loop := false, false
		for _, a := range it.Found {
			switch {
			case isWildcard(a):
				pub = true
			case isLoopbackAddr(a):
				loop = true
			case !wantsPublic(bind) || a == bind:
				pub = true
			}
		}
		switch {
		case len(it.Found) == 0:
			it.Problem = fmt.Sprintf("Nothing on the server listens on port %d, so this forward isn't active.", f.RemotePort)
			missing = true
		case wantsPublic(bind) && !pub && loop:
			it.Problem = fmt.Sprintf("Port %d only listens on the server's loopback (%s), so visitors can't reach it. sshd ignored the %s bind address.", f.RemotePort, strings.Join(it.Found, ", "), it.Bind)
			gw = true
		default:
			it.OK = true
		}
		pf.Items = append(pf.Items, it)
	}
	if s.Probe && s.CheckPort > 0 {
		it := PreflightItem{Port: s.CheckPort, Bind: "127.0.0.1", Found: byPort[s.CheckPort], Check: true, OK: true}
		for _, a := range it.Found {
			if !isLoopbackAddr(a) {
				it.OK = false
				it.Problem = fmt.Sprintf("The tunnel check port %d listens on %s, not only on the server's loopback.", s.CheckPort, a)
			}
		}
		if len(it.Found) == 0 {
			it.OK = false
			it.Problem = fmt.Sprintf("The tunnel check port %d isn't listening on the server.", s.CheckPort)
		}
		pf.Items = append(pf.Items, it)
	}
	for _, it := range pf.Items {
		if !it.OK {
			pf.State = PreflightWarning
		}
	}
	if gw {
		cur := ""
		for _, l := range sshd {
			if strings.Contains(strings.ToLower(l), "gatewayports") {
				cur = l
			}
		}
		win := tool == "netstat-win"
		conf, restart := "/etc/ssh/sshd_config", "`sudo systemctl restart ssh` (Debian/Ubuntu) or `sudo systemctl restart sshd`"
		if win {
			conf, restart = `C:\ProgramData\ssh\sshd_config`, "`Restart-Service sshd` in an administrator PowerShell"
		}
		fix := "On the server, set `GatewayPorts clientspecified` in " + conf + " (above any Match block"
		if cur != "" {
			fix += "; it currently has `" + cur + "`"
		}
		fix += "), then restart sshd with " + restart + ", and choose Reconnect now (it also reconnects by itself every 5 minutes while this check fails)."
		var ports []string
		for _, it := range pf.Items {
			if !it.OK && !it.Check {
				ports = append(ports, strconv.Itoa(it.Port))
			}
		}
		fw := "`sudo ufw allow " + strings.Join(ports, ",") + "/tcp`"
		if win {
			fw = "`New-NetFirewallRule -DisplayName CMDdy -Direction Inbound -Protocol TCP -LocalPort " + strings.Join(ports, ",") + " -Action Allow`"
		}
		pf.Fixes = append(pf.Fixes, fix,
			"Open the ports in the server's firewall too, for example "+fw+", and in any cloud firewall or security group.")
	}
	if missing {
		who := "`sudo ss -ltnp` or `sudo lsof -iTCP -sTCP:LISTEN`"
		if tool == "netstat-win" {
			who = "`netstat -ano | findstr LISTENING`"
		}
		pf.Fixes = append(pf.Fixes,
			"Check that no other program holds the port on the server ("+who+"). Ports below 1024 need a root login, or forward a higher port and redirect it with the firewall.")
	}
	for _, it := range pf.Items {
		if it.Check && !it.OK {
			pf.Fixes = append(pf.Fixes, fmt.Sprintf("Pick a different tunnel check port than %d in the tunnel settings if another program uses it on the server.", s.CheckPort))
		}
	}
	return pf
}

// runPreflight waits until the connection is up, runs the server-side check, and
// repeats it every minute while it finds problems. The health checks start once it
// passes (or once it is clear that the server can't run it).
func (m *Manager) runPreflight(ctx context.Context, s models.TunnelSettings, gen int, run func(ctx context.Context, cmd string) (string, error)) {
	for {
		m.mu.Lock()
		cur, up := m.gen == gen, m.st.State == StateConnected
		m.mu.Unlock()
		if !cur {
			return
		}
		if up {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
	go m.runFirewallCheck(ctx, s, gen, run, nil)
	last := ""
	for round := 1; ; round++ {
		m.mu.Lock()
		if m.gen != gen {
			m.mu.Unlock()
			return
		}
		if m.st.Preflight == nil {
			m.st.Preflight = &Preflight{Time: time.Now(), State: PreflightRunning}
		}
		m.mu.Unlock()
		rctx, done := context.WithTimeout(ctx, 30*time.Second)
		out, err := run(rctx, preflightCommand())
		done()
		if ctx.Err() != nil {
			return
		}
		tool, ls, sshd, ran := parsePreflight(out)
		if !ran && ctx.Err() == nil {
			wctx, wdone := context.WithTimeout(ctx, 30*time.Second)
			wout, werr := run(wctx, windowsPreflightCommand)
			wdone()
			if t, l, d, ok := parsePreflight(wout); ok {
				tool, ls, sshd, ran, err = t, l, d, ok, werr
			}
		}
		var pf Preflight
		switch {
		case !ran || tool == "" || tool == "none":
			why := "the server didn't run the check"
			if err != nil {
				why += ": " + err.Error()
			} else if ran {
				why = "the server has none of ss, netstat, /proc/net/tcp or lsof"
			}
			pf = Preflight{Time: time.Now(), State: PreflightUnavailable, Tool: tool, SSHD: sshd,
				Note:  "Couldn't check which ports the server listens on (" + why + "). The health checks run anyway.",
				Fixes: []string{"If the SSH account is limited to port forwarding (a command=, restrict or no-pty option in authorized_keys, or ForceCommand in sshd_config), allowing it to run commands lets this check run."}}
		default:
			es := s
			m.mu.Lock()
			if m.st.EchoSocket != "" {
				es.CheckPort = 0 // the echo forward is a Unix socket, not a port to look for
			}
			m.mu.Unlock()
			pf = evaluatePreflight(es, tool, ls, sshd)
		}
		pf.Checks = pf.State != PreflightWarning
		m.mu.Lock()
		if m.gen != gen {
			m.mu.Unlock()
			return
		}
		m.st.Preflight = &pf
		key := pf.State
		for _, it := range pf.Items {
			key += "|" + it.Problem
		}
		if key != last {
			switch pf.State {
			case PreflightOK:
				m.addLogLocked(fmt.Sprintf("[tunnel] server check passed (%s): every forwarded port listens as asked; starting health checks", pf.Tool))
			case PreflightUnavailable:
				m.addLogLocked("[tunnel] " + pf.Note)
			default:
				for _, it := range pf.Items {
					if !it.OK {
						m.addLogLocked("[tunnel] server check: " + it.Problem)
					}
				}
				m.addLogLocked("[tunnel] health checks wait until the server check passes (checking again every minute)")
			}
		}
		m.mu.Unlock()
		if key != last && pf.State == PreflightWarning {
			msg := ""
			for _, it := range pf.Items {
				if !it.OK {
					msg += it.Problem + " "
				}
			}
			if len(pf.Fixes) > 0 {
				msg += pf.Fixes[0]
			}
			if m.Notify != nil {
				m.Notify("tunnel", "SSH tunnel: the server isn't listening as expected", strings.TrimSpace(msg))
			}
		}
		last = key
		if pf.State != PreflightWarning {
			return
		}
		// sshd only applies a changed GatewayPorts to new forwards: reconnect now and then
		// so a fixed server is picked up without a manual reconnect.
		if round%5 == 0 {
			m.logf("[tunnel] server check still failing; reconnecting to pick up any change on the server")
			m.Restart()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// preflightPassed reports whether the health checks may run for this connection.
func (m *Manager) preflightPassed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st.Preflight != nil && m.st.Preflight.Checks
}
