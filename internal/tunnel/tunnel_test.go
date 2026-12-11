package tunnel

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestForwardSpec(t *testing.T) {
	cases := map[string]models.TunnelForward{
		"0.0.0.0:443:127.0.0.1:443": {RemoteBind: "0.0.0.0", RemotePort: 443, LocalPort: 443},
		"8080:127.0.0.1:80":         {RemotePort: 8080, LocalPort: 80},
		"[::]:8443:127.0.0.1:443":   {RemoteBind: "::", RemotePort: 8443, LocalPort: 443},
	}
	for want, f := range cases {
		if got := forwardSpec(f); got != want {
			t.Errorf("forwardSpec = %q, want %q", got, want)
		}
	}
}

func TestArgsKeepSecretsOffCommandLine(t *testing.T) {
	m := New(t.TempDir())
	s := models.DefaultTunnelSettings()
	s.Host, s.User, s.Auth, s.Password = "vps.example.com", "tun", "password", "hunter2-secret"
	args, env, err := m.args("ssh", s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " "), "hunter2") {
		t.Fatal("password on the ssh command line")
	}
	if !strings.Contains(strings.Join(env, " "), "CC_SSH_SECRET=hunter2-secret") {
		t.Fatal("password not passed to the askpass helper")
	}
	if args[len(args)-2] != "--" || args[len(args)-1] != "vps.example.com" {
		t.Fatalf("host must follow --: %v", args[len(args)-2:])
	}
}

func TestCheckTargetAndPick(t *testing.T) {
	fs := []models.TunnelForward{{RemoteBind: "", RemotePort: 8080, LocalPort: 80}, {RemoteBind: "203.0.113.5", RemotePort: 8443, LocalPort: 443}}
	f, ok := pickCheckForward(fs)
	if !ok || f.LocalPort != 443 || checkTarget(f) != "203.0.113.5:8443" {
		t.Fatalf("got %+v %v %s", f, ok, checkTarget(f))
	}
	if checkTarget(fs[0]) != "127.0.0.1:8080" {
		t.Fatal(checkTarget(fs[0]))
	}
	if _, ok := pickCheckForward([]models.TunnelForward{{RemotePort: 2222, LocalPort: 22}}); ok {
		t.Fatal("non-HTTP forward picked for the Caddy check")
	}
}

func TestEchoRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveEcho(ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := echoOnce(c, time.Now()); err != nil {
		t.Fatalf("echo failed: %v", err)
	}
	// Something that closes at once (like ssh when the far end is gone) must fail.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln2.Close()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	c2, _ := net.Dial("tcp", ln2.Addr().String())
	if _, err := echoOnce(c2, time.Now()); err == nil {
		t.Fatal("closed connection counted as a working tunnel")
	}
	c3, _ := net.Dial("tcp", ln2.Addr().String())
	if err := caddyCheck(c3, 443); err == nil {
		t.Fatal("closed connection counted as Caddy answering")
	}
}

func TestWithExtraForwards(t *testing.T) {
	got := withExtraForwards("ssh", []string{"-N", "-R", "a", "--", "host"}, []string{"-L", "x"})
	if strings.Join(got, " ") != "-N -R a -L x -- host" {
		t.Fatal(got)
	}
	got = withExtraForwards("plink", []string{"-ssh", "-R", "a", "host"}, []string{"-L", "x"})
	if strings.Join(got, " ") != "-ssh -R a -L x host" {
		t.Fatal(got)
	}
}

func TestWriteProxyHeaderV2(t *testing.T) {
	var b strings.Builder
	src := &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 51000}
	dst := &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 443}
	if err := writeProxyHeader(&b, src, dst); err != nil {
		t.Fatal(err)
	}
	h := []byte(b.String())
	if len(h) != 16+12 || h[12] != 0x21 || h[13] != 0x11 || h[15] != 12 {
		t.Fatalf("bad IPv4 header % x", h)
	}
	if net.IP(h[16:20]).String() != "203.0.113.9" || int(h[24])<<8|int(h[25]) != 51000 {
		t.Fatalf("bad source in % x", h)
	}
	b.Reset()
	_ = writeProxyHeader(&b, &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1}, dst)
	if h := []byte(b.String()); len(h) != 16+36 || h[13] != 0x21 {
		t.Fatalf("bad IPv6 header % x", h)
	}
}

func TestEchoSocketPath(t *testing.T) {
	if got := echoSocketPath("deploy", 37583); got != "/tmp/cmddy-check-deploy-37583.sock" {
		t.Fatalf("got %q", got)
	}
	// Anything outside [A-Za-z0-9._-] is replaced, so the path is safe in "rm -f <path>".
	got := echoSocketPath("a b;rm -rf /$(x)'é", 1)
	if got != "/tmp/cmddy-check-a_b_rm_-rf____x___-1.sock" {
		t.Fatalf("got %q", got)
	}
}
