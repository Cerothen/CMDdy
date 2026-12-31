package tunnel

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/portagent"
)

// The firewall check runs over SSH once the login works: it reads the server's own firewall
// rules (see portagent.FirewallCommand) and looks for ones that drop the forwarded ports or,
// for the SSH-controlled agent, the WireGuard port.

// Firewall check states.
const (
	FirewallOK      = "ok"
	FirewallBlocked = "blocked"
	FirewallUnknown = "unavailable"
)

// FirewallItem is a port the server's firewall blocks.
type FirewallItem struct {
	Port      int    `json:"port"`
	Proto     string `json:"proto"`
	WireGuard bool   `json:"wireguard"` // CMDdy's own WireGuard port, not a forward
	Rule      string `json:"rule"`
}

// FirewallCheck is the result of the check.
type FirewallCheck struct {
	Time  time.Time      `json:"time"`
	State string         `json:"state"`
	Items []FirewallItem `json:"items"`
	Fixes []string       `json:"fixes"`
	Note  string         `json:"note"`
}

// evaluateFirewall judges the WireGuard port (SSH-controlled agent only) and every forward
// that visitors should reach.
func evaluateFirewall(s models.TunnelSettings, f *portagent.Firewall) FirewallCheck {
	fc := FirewallCheck{Time: time.Now(), State: FirewallOK, Items: []FirewallItem{}, Fixes: []string{}}
	unread := false
	check := func(p portagent.FirewallPacket, wg bool) {
		unread = unread || !f.Readable(p.V6)
		for _, b := range f.Blocks(p) {
			fc.Items = append(fc.Items, FirewallItem{Port: p.Port, Proto: p.Proto, WireGuard: wg, Rule: b.Rule})
			if !slices.Contains(fc.Fixes, b.Fix) {
				fc.Fixes = append(fc.Fixes, b.Fix)
			}
		}
	}
	if s.Client == models.TunnelWGSSH {
		check(portagent.FirewallPacket{Proto: "udp", Port: s.WGPort, V6: f.Client.Is6(), Src: f.Client}, true)
	}
	for _, fw := range s.Forwards {
		// A blank address is every address for the agent, and loopback for sshd.
		if bind := strings.TrimSpace(fw.RemoteBind); !wantsPublic(bind) && (bind != "" || !s.WireGuard()) {
			continue
		}
		proto := fw.Protocol
		if proto == "" {
			proto = "tcp"
		}
		ip, _ := netip.ParseAddr(strings.Trim(strings.TrimSpace(fw.RemoteBind), "[]"))
		check(portagent.FirewallPacket{Proto: proto, Port: fw.RemotePort, V6: ip.Is6()}, false)
	}
	switch {
	case len(fc.Items) > 0:
		fc.State = FirewallBlocked
	case unread:
		fc.State = FirewallUnknown
		fc.Note = "Couldn't read the server's firewall rules, so CMDdy can't tell whether they block a port."
		if f.NoRoot {
			fc.Note = "Couldn't read the server's firewall rules: that needs an SSH user that is root or can use sudo without a password."
		}
		switch {
		case f.UFW:
			fc.Fixes = append(fc.Fixes, "The server uses ufw. See what it allows with `sudo ufw status`, and allow a port with, for example, `sudo ufw allow "+examplePort(s)+"`.")
		case f.Firewalld:
			fc.Fixes = append(fc.Fixes, "The server uses firewalld. See what it allows with `sudo firewall-cmd --list-all`, and allow a port with, for example, `sudo firewall-cmd --permanent --add-port="+examplePort(s)+" && sudo firewall-cmd --reload`.")
		default:
			fc.Fixes = append(fc.Fixes, "See the rules on the server with `sudo iptables -S` and `sudo nft list ruleset`.")
		}
	}
	return fc
}

// examplePort is the port to show in a command: the one the tunnel itself needs, else the
// first forward.
func examplePort(s models.TunnelSettings) string {
	if s.Client != models.TunnelWGSSH && len(s.Forwards) > 0 {
		proto := s.Forwards[0].Protocol
		if proto == "" {
			proto = "tcp"
		}
		return fmt.Sprintf("%d/%s", s.Forwards[0].RemotePort, proto)
	}
	return fmt.Sprintf("%d/udp", s.WGPort)
}

// runFirewallCheck checks the server's firewall and repeats it every minute while it blocks
// a port. first gets the first result (nil when the server can't run the check).
func (m *Manager) runFirewallCheck(ctx context.Context, s models.TunnelSettings, gen int, run func(ctx context.Context, cmd string) (string, error), first chan<- *FirewallCheck) {
	last := ""
	for {
		rctx, done := context.WithTimeout(ctx, 30*time.Second)
		out, _ := run(rctx, portagent.FirewallCommand)
		done()
		var fc *FirewallCheck
		if f, ok := portagent.ParseFirewall(out); ok && len(f.Tools) > 0 {
			c := evaluateFirewall(s, f)
			fc = &c
		}
		m.mu.Lock()
		if m.gen != gen || ctx.Err() != nil {
			m.mu.Unlock()
			return
		}
		m.st.Firewall = fc
		m.mu.Unlock()
		if first != nil {
			first <- fc
			first = nil
		}
		if fc == nil {
			return
		}
		key := fc.State
		for _, it := range fc.Items {
			key += fmt.Sprintf("|%d/%s %s", it.Port, it.Proto, it.Rule)
		}
		if key != last {
			for _, it := range fc.Items {
				m.logf("[tunnel] the server's firewall blocks %s port %d (%s)", strings.ToUpper(it.Proto), it.Port, it.Rule)
			}
			if fc.State == FirewallUnknown {
				m.logf("[tunnel] %s", fc.Note)
			}
			if fc.State == FirewallOK && last != "" {
				m.logf("[tunnel] the server's firewall no longer blocks the tunnel's ports")
			}
			last = key
		}
		if fc.State != FirewallBlocked {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// handshakeHint explains a missing WireGuard handshake from the firewall check's result
// (nil = the check didn't run).
func handshakeHint(port int, fc *FirewallCheck) string {
	if fc != nil {
		// The WireGuard port is judged first, so its fix comes first.
		if len(fc.Items) > 0 && fc.Items[0].WireGuard {
			return fmt.Sprintf("The server's firewall blocks UDP port %d. Run on the server: %s", port, fc.Fixes[0])
		}
		if fc.State != FirewallUnknown {
			return fmt.Sprintf("The server's own firewall doesn't seem to block UDP port %d. Allow it in the hosting provider's cloud firewall or security group too, and check that your own network lets UDP out.", port)
		}
	}
	return fmt.Sprintf("Allow UDP port %d in the remote host's firewall (and any cloud security group).", port)
}
