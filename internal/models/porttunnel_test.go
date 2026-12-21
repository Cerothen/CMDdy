package models

import "testing"

func TestTunnelForwardHelpers(t *testing.T) {
	f := TunnelForward{Protocol: "tcp", LocalPort: 443}
	if !f.Loopback() {
		t.Error("a TCP forward to Caddy is loopback")
	}
	for _, x := range []TunnelForward{{Protocol: "udp", LocalPort: 443}, {Protocol: "tcp", DestHost: "192.168.1.2", LocalPort: 80}} {
		if x.Loopback() {
			t.Errorf("%+v is not a loopback TCP forward", x)
		}
	}
	if !f.ForAgent(3) {
		t.Error("no agents = every agent")
	}
	f.Agents = []int64{1, 2}
	if f.ForAgent(3) || !f.ForAgent(2) {
		t.Error("ForAgent ignores the agent list")
	}
}

func TestTunnelSettingsClients(t *testing.T) {
	s := TunnelSettings{Client: "nonsense", Forwards: []TunnelForward{{Protocol: ""}}}.Normalized()
	if s.Client != TunnelBuiltin || s.Forwards[0].Protocol != "tcp" || s.WGPort != DefaultWGPort {
		t.Errorf("Normalized = %+v", s)
	}
	for c, wg := range map[string]bool{TunnelWGSSH: true, TunnelWGAgent: true, TunnelBuiltin: false, TunnelOpenSSH: false} {
		s := TunnelSettings{Client: c}.Normalized()
		if s.Client != c || s.WireGuard() != wg {
			t.Errorf("client %s: %+v", c, s)
		}
	}
	s = TunnelSettings{Enabled: true, Client: TunnelWGAgent, PassClientIP: true}
	if !s.PassesClientIP() {
		t.Error("WireGuard modes pass visitor addresses")
	}
	if (TunnelSettings{Enabled: true, Client: TunnelPlink, PassClientIP: true}).PassesClientIP() {
		t.Error("plink can't pass visitor addresses")
	}
}
