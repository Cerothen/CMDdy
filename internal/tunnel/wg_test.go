package tunnel

import (
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/portagent"
)

func TestRemoteOSArch(t *testing.T) {
	cases := map[[2]string]string{
		{"Linux x86_64\n", ""}: "linux-amd64",
		{"Linux aarch64", ""}:  "linux-arm64",
		{"Linux armv7l", ""}:   "linux-arm",
		{"Linux mips", "1"}:    "linux-mipsle",
		{"Linux mips", "2"}:    "linux-mips",
		{"FreeBSD amd64", ""}:  "freebsd-amd64",
		{"Darwin arm64", ""}:   "darwin-arm64",
		{"Linux riscv64", ""}:  "linux-riscv64",
		{"Linux i686", ""}:     "linux-386",
	}
	for in, want := range cases {
		if got, err := RemoteOSArch(in[0], in[1]); err != nil || got != want {
			t.Errorf("RemoteOSArch(%q) = %q %v, want %q", in[0], got, err, want)
		}
	}
	for _, bad := range []string{"", "MINGW64_NT-10.0 x86_64", "Linux s390x"} {
		if _, err := RemoteOSArch(bad, ""); err == nil {
			t.Errorf("RemoteOSArch(%q) accepted", bad)
		}
	}
}

func TestUniquePortsAndTCPForwards(t *testing.T) {
	if got := uniquePorts(22, 51820, 22, 0); !reflect.DeepEqual(got, []int{22, 51820}) {
		t.Errorf("uniquePorts = %v", got)
	}
	fs := []models.TunnelForward{{Protocol: "tcp", RemotePort: 443}, {Protocol: "udp", RemotePort: 443}}
	if got := tcpForwards(fs); len(got) != 1 || got[0].Protocol != "tcp" {
		t.Errorf("tcpForwards = %+v", got)
	}
}

func TestForwardSpecDestination(t *testing.T) {
	f := models.TunnelForward{RemoteBind: "0.0.0.0", RemotePort: 8080, LocalPort: 80, DestHost: "192.168.1.5"}
	if got := forwardSpec(f); got != "0.0.0.0:8080:192.168.1.5:80" {
		t.Errorf("forwardSpec = %q", got)
	}
	f.DestHost = ""
	if got := forwardSpec(f); got != "0.0.0.0:8080:127.0.0.1:80" {
		t.Errorf("forwardSpec = %q", got)
	}
}

// Shared agents get the hostnames for Caddy's ports; other ports and dedicated agents don't.
func TestAgentForwards(t *testing.T) {
	m := New(t.TempDir())
	m.WG.Sites = func() Sites { return Sites{HTTPPort: 80, HTTPSPort: 443, Hosts: []string{"a.test"}} }
	s := models.TunnelSettings{Forwards: []models.TunnelForward{
		{Protocol: "tcp", RemotePort: 443, LocalPort: 443}, {Protocol: "udp", RemotePort: 443, LocalPort: 443}, {Protocol: "tcp", RemotePort: 80, LocalPort: 80},
		{Protocol: "tcp", RemotePort: 25, LocalPort: 25}, {Protocol: "udp", RemotePort: 80, LocalPort: 80}, {Protocol: "tcp", RemotePort: 8443, LocalPort: 443, DestHost: "192.168.1.5"}}}
	var in []portagent.Forward
	for i, f := range s.Forwards {
		in = append(in, portagent.Forward{ID: i, Proto: f.Protocol, Port: f.RemotePort})
	}
	if out := m.agentForwards(models.WGAgent{Kind: models.AgentDedicated}, in, s); !reflect.DeepEqual(out, in) {
		t.Errorf("a dedicated agent got hostnames: %+v", out)
	}
	for i, f := range m.agentForwards(models.WGAgent{Kind: models.AgentShared, CatchAll: true}, in, s) {
		if want := i < 3; f.ByHost != want || f.Default != want || (len(f.Hosts) == 1) != want {
			t.Errorf("forward %d: %+v", i, f)
		}
	}
}

func TestAgentPorts(t *testing.T) {
	in := []portagent.Forward{{ID: 0, Proto: "tcp", Port: 443}, {ID: 1, Proto: "udp", Port: 443}}
	if ask, skipped := agentPorts(models.WGAgent{Transport: models.AgentWireGuard}, in); len(ask) != 2 || skipped != nil {
		t.Errorf("WireGuard: %+v %+v", ask, skipped)
	}
	ask, skipped := agentPorts(models.WGAgent{Transport: models.AgentWebSocket}, in)
	if len(ask) != 1 || ask[0].ID != 0 || len(skipped) != 1 || skipped[0].ID != 1 || !skipped[0].Skipped || !skipped[0].OK {
		t.Errorf("WebSocket: %+v %+v", ask, skipped)
	}
}

func TestWebSocketNames(t *testing.T) {
	web := []portagent.Forward{{Proto: "tcp", Port: 443}, {Proto: "udp", Port: 8443}}
	for name, c := range map[string]struct {
		a    models.WGAgent
		want []string
	}{
		"own port":       {models.WGAgent{Host: "vps.test", UDPPort: 8443}, []string{""}},
		"forwarded port": {models.WGAgent{Host: "vps.test", UDPPort: 443}, []string{"cmddy-agent.vps.test", ""}},
		"shared":         {models.WGAgent{Host: "203.0.113.5", UDPPort: 8443, Kind: models.AgentShared}, []string{"cmddy-agent.internal", ""}},
		"behind a proxy": {models.WGAgent{Host: "vps.test", UDPPort: 443, WSPath: "/tunnel"}, []string{""}},
	} {
		if got := webSocketNames(c.a, web); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestHostsChanged(t *testing.T) {
	m := New(t.TempDir())
	m.HostsChanged() // nobody waits
	ch := m.hostsChanged()
	select {
	case <-ch:
		t.Fatal("signalled before a change")
	default:
	}
	m.HostsChanged()
	<-ch
	if m.hostsChanged() == ch {
		t.Error("the used channel was returned again")
	}
}

func TestRefusedHosts(t *testing.T) {
	got := refusedHosts([]portagent.ForwardStatus{{ID: 0, OK: true}, {ID: 1, OK: true, Conflicts: []string{"a.test", "*"}, Denied: []string{"b.test"}}})
	if len(got) != 2 || got[0] != "forward 2: another CMDdy on this agent already serves a.test, unmatched traffic" {
		t.Errorf("refusedHosts = %q", got)
	}
}

func TestPortsState(t *testing.T) {
	for _, c := range []struct {
		bad, ports int
		want       string
	}{{0, 0, StateConnected}, {0, 2, StateConnected}, {1, 2, StatePartial}, {2, 2, StateError}} {
		if got := portsState(c.bad, c.ports); got != c.want {
			t.Errorf("portsState(%d, %d) = %s, want %s", c.bad, c.ports, got, c.want)
		}
	}
}

func TestAgentRetryWait(t *testing.T) {
	var got []time.Duration
	wait := time.Duration(0)
	for range 6 {
		wait = agentRetryWait(wait, false)
		got = append(got, wait/time.Second)
	}
	if want := []time.Duration{1, 2, 4, 8, 10, 10}; !slices.Equal(got, want) {
		t.Errorf("waits = %v s, want %v", got, want)
	}
	if w := agentRetryWait(agentRetryMax, true); w != time.Second {
		t.Errorf("after a connection: %v, want 1s", w)
	}
}

func TestReconnectAgent(t *testing.T) {
	m := New(t.TempDir())
	if m.ReconnectAgent(7) {
		t.Error("an agent that isn't running was reconnected")
	}
	key, _, err := portagent.GenerateSSHKey("test")
	if err != nil {
		t.Fatal(err)
	}
	dials := make(chan struct{}, 8)
	link := agentLink{
		dial: func(ctx context.Context) (net.Conn, error) { // hangs like an agent that never answers
			dials <- struct{}{}
			<-ctx.Done()
			return nil, errors.New("no answer")
		},
		failed:    func(bool) {},
		handshake: func() time.Time { return time.Time{} },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan struct{})
	go func() {
		m.controlAgent(ctx, models.WGAgent{ID: 7, SSHClientKey: key, SSHHostKey: key}, nil, models.TunnelSettings{}, link, func() {})
		close(ended)
	}()
	wait := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal(what)
		}
	}
	wait(dials, "no first try")
	if !m.ReconnectAgent(7) {
		t.Fatal("the running agent was not found")
	}
	wait(dials, "no new try after ReconnectAgent")
	cancel()
	wait(ended, "controlAgent did not stop")
	if m.ReconnectAgent(7) {
		t.Error("a stopped agent was reconnected")
	}
}
