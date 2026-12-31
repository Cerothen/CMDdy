package tunnel

import (
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/portagent"
)

func TestEvaluateFirewall(t *testing.T) {
	parse := func(out string) *portagent.Firewall {
		t.Helper()
		f, ok := portagent.ParseFirewall("@@cmddy-firewall\n@@conn 198.51.100.7 50000 10.0.0.5 22\n" + out + "@@end\n")
		if !ok {
			t.Fatal("output not recognised")
		}
		return f
	}
	s := models.TunnelSettings{Client: models.TunnelWGSSH, WGPort: 51820, Forwards: []models.TunnelForward{
		{RemoteBind: "0.0.0.0", RemotePort: 443}, {RemoteBind: "", RemotePort: 443, Protocol: "udp"}, {RemoteBind: "127.0.0.1", RemotePort: 8080}}}

	drop := parse("@@iptables iptables v1.8.7\n-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n")
	fc := evaluateFirewall(s, drop)
	if fc.State != FirewallBlocked || len(fc.Items) != 2 || !fc.Items[0].WireGuard || fc.Items[1].Port != 443 || fc.Items[1].Proto != "udp" || len(fc.Fixes) != 2 {
		t.Errorf("blocked = %+v", fc)
	}
	if h := handshakeHint(51820, &fc); !strings.Contains(h, "blocks UDP port 51820") || !strings.Contains(h, "--dport 51820 -j ACCEPT") {
		t.Errorf("hint = %q", h)
	}
	// sshd only opens a blank address on loopback, and there is no WireGuard port.
	s.Client = models.TunnelBuiltin
	if fc = evaluateFirewall(s, drop); fc.State != FirewallOK {
		t.Errorf("SSH tunnel = %+v", fc)
	}

	s.Client = models.TunnelWGSSH
	fc = evaluateFirewall(s, parse("@@iptables iptables v1.8.7\n-P INPUT ACCEPT\n"))
	if h := handshakeHint(51820, &fc); fc.State != FirewallOK || !strings.Contains(h, "cloud firewall") {
		t.Errorf("open = %+v, hint %q", fc, h)
	}
	fc = evaluateFirewall(s, parse("@@noroot\n@@iptables iptables v1.8.7\n@@denied\n@@ufw\n"))
	if fc.State != FirewallUnknown || !strings.Contains(fc.Note, "root") || len(fc.Fixes) != 1 || !strings.Contains(fc.Fixes[0], "ufw allow 51820/udp") {
		t.Errorf("unreadable = %+v", fc)
	}
	if h := handshakeHint(51820, nil); !strings.Contains(h, "Allow UDP port 51820") {
		t.Errorf("hint without a check = %q", h)
	}
}
