package tunnel

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestParseHostPort(t *testing.T) {
	cases := map[string]struct {
		a string
		p int
	}{
		"127.0.0.1:443": {"127.0.0.1", 443}, "[::1]:443": {"::1", 443}, "0.0.0.0:80": {"0.0.0.0", 80},
		"*:80": {"*", 80}, ":::80": {"::", 80}, "127.0.0.53%lo:53": {"127.0.0.53", 53},
		"*.22": {"*", 22}, "127.0.0.1.8080": {"127.0.0.1", 8080}, "::1.443": {"::1", 443}, "[::]:443": {"::", 443},
	}
	for in, want := range cases {
		a, p, ok := parseHostPort(in)
		if !ok || a != want.a || p != want.p {
			t.Errorf("%q: got %q %d %v, want %q %d", in, a, p, ok, want.a, want.p)
		}
	}
	for _, bad := range []string{"0.0.0.0:*", "*.*", "LISTEN", "4096", "users:((\"sshd\",pid=1,fd=3))"} {
		if _, _, ok := parseHostPort(bad); ok {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func listenSet(ls []listener) map[string]bool {
	m := map[string]bool{}
	for _, l := range ls {
		m[l.addr+"|"+strconv.Itoa(l.port)] = true
	}
	return m
}

func TestParsePreflightTools(t *testing.T) {
	ss := "@@cmddy-preflight\n@@tool ss\nLISTEN 0 128 127.0.0.1:443 0.0.0.0:*\nLISTEN 0 128 [::1]:443 [::]:*\nLISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n@@sshd\n#GatewayPorts no\nGatewayPorts no\n@@end\n"
	tool, ls, sshd, ran := parsePreflight(ss)
	set := listenSet(ls)
	if !ran || tool != "ss" || !set["127.0.0.1|443"] || !set["::1|443"] || !set["0.0.0.0|22"] || len(ls) != 3 {
		t.Fatalf("ss: %v %q %v", ran, tool, ls)
	}
	if len(sshd) != 2 {
		t.Fatalf("sshd lines: %v", sshd)
	}
	ssHead := "@@cmddy-preflight\n@@tool ss\nState Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 *:80 *:*\n@@sshd\n@@end\n"
	if _, ls, _, _ := parsePreflight(ssHead); len(ls) != 1 || ls[0].addr != "*" || ls[0].port != 80 {
		t.Fatalf("ss with header: %v", ls)
	}
	ns := "@@cmddy-preflight\n@@tool netstat\nActive Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address Foreign Address State\ntcp 0 0 127.0.0.1:80 0.0.0.0:* LISTEN\ntcp6 0 0 :::443 :::* LISTEN\ntcp 0 0 10.0.0.5:22 10.0.0.9:5000 ESTABLISHED\nunix 2 [ ACC ] STREAM LISTENING 1234 /run/x.sock\ntcp4 0 0 *.8080 *.* LISTEN\n@@sshd\n@@end\n"
	_, ls, _, _ = parsePreflight(ns)
	set = listenSet(ls)
	if len(ls) != 3 || !set["127.0.0.1|80"] || !set["::|443"] || !set["*|8080"] {
		t.Fatalf("netstat: %v", ls)
	}
	lsof := "@@cmddy-preflight\n@@tool lsof\nCOMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nsshd 991 tun 9u IPv4 12345 0t0 TCP 127.0.0.1:443 (LISTEN)\nsshd 991 tun 10u IPv6 12346 0t0 TCP [::1]:443 (LISTEN)\n@@sshd\n@@end\n"
	_, ls, _, _ = parsePreflight(lsof)
	set = listenSet(ls)
	if len(ls) != 2 || !set["127.0.0.1|443"] || !set["::1|443"] {
		t.Fatalf("lsof: %v", ls)
	}
	proc := "@@cmddy-preflight\n@@tool proc\n  sl  local_address rem_address   st tx_queue rx_queue\n   0: 0100007F:01BB 00000000:0000 0A 00000000:00000000\n   1: 00000000:0050 00000000:0000 0A 00000000:00000000\n   2: 0100007F:0016 0100007F:9C40 01 00000000:00000000\n  sl  local_address                         remote_address\n   0: 00000000000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 00\n@@sshd\n@@end\n"
	_, ls, _, _ = parsePreflight(proc)
	set = listenSet(ls)
	if len(ls) != 3 || !set["127.0.0.1|443"] || !set["0.0.0.0|80"] || !set["::1|443"] {
		t.Fatalf("proc: %v", ls)
	}
	if tool, _, _, ran := parsePreflight("@@cmddy-preflight\n@@tool none\n@@sshd\n@@end\n"); !ran || tool != "none" {
		t.Fatal("none")
	}
	if _, _, _, ran := parsePreflight("This service allows sftp connections only.\n"); ran {
		t.Fatal("restricted shell should not count as run")
	}
}

func TestEvaluatePreflight(t *testing.T) {
	s := models.TunnelSettings{Probe: true, CheckPort: 37583, Forwards: []models.TunnelForward{
		{RemoteBind: "0.0.0.0", RemotePort: 80, LocalPort: 80}, {RemoteBind: "0.0.0.0", RemotePort: 443, LocalPort: 443}}}
	// The user's case: sshd without GatewayPorts binds loopback only.
	pf := evaluatePreflight(s, "ss", []listener{{"127.0.0.1", 80}, {"::1", 80}, {"127.0.0.1", 443}, {"::1", 443}, {"127.0.0.1", 37583}}, []string{"GatewayPorts no"})
	if pf.State != PreflightWarning || pf.Items[0].OK || pf.Items[1].OK || !pf.Items[2].OK || !pf.Items[2].Check {
		t.Fatalf("loopback-only should warn: %+v", pf)
	}
	if len(pf.Fixes) < 2 || !strings.Contains(pf.Fixes[0], "GatewayPorts clientspecified") || !strings.Contains(pf.Fixes[0], "GatewayPorts no") {
		t.Fatalf("fixes: %v", pf.Fixes)
	}
	pf = evaluatePreflight(s, "ss", []listener{{"0.0.0.0", 80}, {"::", 443}, {"127.0.0.1", 37583}}, nil)
	if pf.State != PreflightOK || len(pf.Fixes) != 0 {
		t.Fatalf("public should pass: %+v", pf)
	}
	pf = evaluatePreflight(s, "ss", []listener{{"0.0.0.0", 80}, {"127.0.0.1", 37583}}, nil)
	if pf.State != PreflightWarning || pf.Items[1].OK || !strings.Contains(pf.Items[1].Problem, "Nothing") {
		t.Fatalf("missing port should warn: %+v", pf)
	}
	// A loopback forward is fine on loopback; the check port must not be public.
	s2 := models.TunnelSettings{Probe: true, CheckPort: 37583, Forwards: []models.TunnelForward{{RemoteBind: "127.0.0.1", RemotePort: 8080, LocalPort: 80}}}
	pf = evaluatePreflight(s2, "ss", []listener{{"127.0.0.1", 8080}, {"0.0.0.0", 37583}}, nil)
	if !pf.Items[0].OK || pf.Items[1].OK || pf.State != PreflightWarning {
		t.Fatalf("loopback forward / public check port: %+v", pf)
	}
}

func TestPreflightCommandQuoting(t *testing.T) {
	if strings.Contains(preflightScript, "'") {
		t.Fatal("the script must not contain single quotes")
	}
	for _, want := range []string{"command -v ss", "command -v netstat", "command -v lsof", "/proc/net/tcp"} {
		if !strings.Contains(preflightScript, want) {
			t.Fatalf("missing %q", want)
		}
	}
}

func TestParsePreflightWindows(t *testing.T) {
	out := "@@cmddy-preflight\r\n@@tool netstat-win\r\n\r\nActive Connections\r\n\r\n" +
		"  Proto  Local Address          Foreign Address        State\r\n" +
		"  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING\r\n" +
		"  TCP    127.0.0.1:80           0.0.0.0:0              LISTENING\r\n" +
		"  TCP    10.0.0.5:22            10.0.0.9:51000         ESTABLISHED\r\n" +
		"  TCP    [::]:443               [::]:0                 LISTENING\r\n" +
		"  UDP    0.0.0.0:500            *:*                    \r\n" +
		"@@sshd\r\n#GatewayPorts no\r\nGatewayPorts clientspecified\r\n@@end\r\n"
	tool, ls, sshd, ran := parsePreflight(out)
	if !ran || tool != "netstat-win" {
		t.Fatalf("tool %q ran %v", tool, ran)
	}
	got := listenSet(ls)
	if len(ls) != 3 || !got["0.0.0.0|443"] || !got["127.0.0.1|80"] || !got["::|443"] {
		t.Fatalf("listeners: %+v", ls)
	}
	if len(sshd) != 1 || sshd[0] != "GatewayPorts clientspecified" {
		t.Fatalf("sshd lines: %q", sshd)
	}
	s := models.TunnelSettings{Forwards: []models.TunnelForward{{RemoteBind: "0.0.0.0", RemotePort: 80, LocalPort: 80}}}
	pf := evaluatePreflight(s, tool, ls, sshd)
	if pf.State != PreflightWarning || len(pf.Fixes) < 2 || !strings.Contains(pf.Fixes[0], `C:\ProgramData\ssh\sshd_config`) ||
		!strings.Contains(pf.Fixes[0], "Restart-Service sshd") || !strings.Contains(pf.Fixes[1], "New-NetFirewallRule") {
		t.Fatalf("windows fixes: %+v", pf)
	}
}

func TestWindowsPreflightCommand(t *testing.T) {
	inner := strings.TrimSuffix(strings.TrimPrefix(windowsPreflightCommand, `cmd /c "`), `"`)
	if inner == windowsPreflightCommand || strings.ContainsAny(inner, `"'`) {
		t.Fatalf("command must be cmd /c \"...\" with no quotes inside: %s", windowsPreflightCommand)
	}
	for _, want := range []string{"@@cmddy-preflight", "@@tool netstat-win", "netstat -an", "@@sshd", `%ProgramData%\ssh\sshd_config`, "@@end"} {
		if !strings.Contains(inner, want) {
			t.Fatalf("missing %q", want)
		}
	}
}

func TestEvaluatePreflightSkipsCheckPortWithoutOne(t *testing.T) {
	// With the echo forward on a Unix socket the check port is 0 and isn't looked for.
	s := models.TunnelSettings{Probe: true, Forwards: []models.TunnelForward{{RemoteBind: "0.0.0.0", RemotePort: 443, LocalPort: 443}}}
	pf := evaluatePreflight(s, "ss", []listener{{"0.0.0.0", 443}}, nil)
	if pf.State != PreflightOK || len(pf.Items) != 1 {
		t.Fatalf("no check-port item expected: %+v", pf)
	}
}
