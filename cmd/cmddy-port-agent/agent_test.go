package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Cerothen/CMDdy/internal/portagent"
)

const (
	cmddyIP = "172.27.232.1"
	agentIP = "172.27.232.2" // the same in every CMDdy: each has its own network stack
)

// testCMDdy is a CMDdy as the agent sees it.
type testCMDdy struct {
	entry portagent.TunnelEntry
	priv  string
	login ssh.Signer
	tun   *portagent.Tunnel
}

// must unwraps a result; a failure stops the test run with its stack.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newTestCMDdy(t *testing.T, name string, port int) *testCMDdy {
	t.Helper()
	priv, pub, err := portagent.GenerateWGKey()
	check(t, err)
	agentPriv, _, err := portagent.GenerateWGKey()
	check(t, err)
	host, _, err := portagent.GenerateSSHKey("host")
	check(t, err)
	key, line, err := portagent.GenerateSSHKey("login")
	check(t, err)
	login, err := ssh.ParsePrivateKey([]byte(key))
	check(t, err)
	return &testCMDdy{priv: priv, login: login, entry: portagent.TunnelEntry{Name: name,
		Config: portagent.Config{PrivateKey: agentPriv, Address: agentIP, PeerKey: pub, PeerIP: cmddyIP, Port: port, HostKey: host, ClientKey: line}}}
}

// connect opens CMDdy's end and answers HTTP requests on vport with its name.
func (c *testCMDdy) connect(t *testing.T, port, vport int) {
	t.Helper()
	pub := must(portagent.WGPublicKey(c.entry.PrivateKey))
	c.tun = must(portagent.Open(c.priv, netip.MustParseAddr(cmddyIP), 0, []portagent.Peer{{PublicKey: pub, Address: netip.MustParseAddr(agentIP),
		Endpoint: fmt.Sprintf("127.0.0.1:%d", port), Keepalive: portagent.Keepalive}}, nil))
	t.Cleanup(c.tun.Close)
	c.answer(must(c.tun.Net.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(cmddyIP), uint16(vport)))))
}

// answer answers HTTP requests with the CMDdy's name, the hostname and the visitor's address.
func (c *testCMDdy) answer(ln net.Listener) {
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				src, _, err := portagent.ReadProxyHeader(conn)
				if err != nil || src == nil {
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				body := c.entry.Name + " " + req.Host + " " + src.IP.String()
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}()
		}
	}()
}

// control opens the forward session; send passes a list and returns the agent's answer.
func (c *testCMDdy) control(t *testing.T) (send func([]portagent.Forward) []portagent.ForwardStatus, end func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return c.session(t, must(c.tun.Net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(netip.MustParseAddr(agentIP), portagent.SSHPort))), nil)
}

// session logs in over raw and opens the forward session. ports get the connections of a
// WebSocket agent.
func (c *testCMDdy) session(t *testing.T, raw net.Conn, ports map[int]*portagent.ConnListener) (send func([]portagent.Forward) []portagent.ForwardStatus, end func()) {
	t.Helper()
	conn, chans, reqs, err := ssh.NewClientConn(raw, agentIP, &ssh.ClientConfig{User: "cmddy", Auth: []ssh.AuthMethod{ssh.PublicKeys(c.login)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	check(t, err)
	cl := ssh.NewClient(conn, chans, reqs)
	if ports != nil {
		portagent.ServeForwards(cl, ports)
	}
	sess := must(cl.NewSession())
	in := must(sess.StdinPipe())
	out := must(sess.StdoutPipe())
	check(t, sess.Start("forward"))
	dec := json.NewDecoder(out)
	return func(f []portagent.Forward) []portagent.ForwardStatus {
		t.Helper()
		check(t, json.NewEncoder(in).Encode(f))
		var ev portagent.Event
		check(t, dec.Decode(&ev))
		return ev.Forwards
	}, func() { _ = cl.Close() }
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c := must(net.ListenPacket("udp", ":0"))
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	l := must(net.Listen("tcp", "127.0.0.1:0"))
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func get(port int, host string) string {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return "closed"
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "error"
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return fmt.Sprintf("%d %s", resp.StatusCode, b)
}

func eventually(t *testing.T, what, want string, f func() string) {
	t.Helper()
	got := ""
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if got = f(); got == want {
			return
		}
	}
	t.Fatalf("%s: got %q, want %q", what, got, want)
}

// Two separate CMDdy instances with the same tunnel addresses share one agent, one UDP
// port and one public port; the hostname picks the instance.
func TestSharedAgent(t *testing.T) {
	udp, web := freePort(t, "udp"), freePort(t, "tcp")
	one, two := newTestCMDdy(t, "one", udp), newTestCMDdy(t, "two", udp)
	path := filepath.Join(t.TempDir(), "config.json")
	f := portagent.File{Port: udp}
	f.Import(one.entry)
	check(t, f.Save(path))
	src := must(loadSource(path))
	// CMDdy is up before the agent: its first packets are refused, and it must recover.
	one.connect(t, udp, 20000)
	time.Sleep(time.Second)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, src, udp) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("agent: %v", err)
		}
	}()

	fwd := func(vport int, hosts ...string) []portagent.Forward {
		return []portagent.Forward{{Proto: "tcp", Bind: "127.0.0.1", Port: web, VPort: vport, ByHost: true, Hosts: hosts}}
	}
	send1, _ := one.control(t)
	if st := send1(fwd(20000, "a.test", "both.test")); len(st) != 1 || !st[0].OK {
		t.Fatalf("forwards of one: %+v", st)
	}
	eventually(t, "one", "200 one a.test 127.0.0.1", func() string { return get(web, "a.test") })

	// The second instance is imported while the agent runs.
	f.Import(two.entry)
	check(t, f.Save(path))
	time.Sleep(watchEvery + time.Second)
	two.connect(t, udp, 20000)
	send2, end2 := two.control(t)
	st := send2(fwd(20000, "b.test", "both.test"))
	if len(st) != 1 || !st[0].OK || len(st[0].Conflicts) != 1 || st[0].Conflicts[0] != "both.test" {
		t.Fatalf("forwards of two: %+v", st)
	}
	eventually(t, "two", "200 two b.test 127.0.0.1", func() string { return get(web, "b.test") })
	for host, want := range map[string]string{"a.test": "200 one a.test 127.0.0.1", "both.test": "200 one both.test 127.0.0.1", "none.test": "421 "} {
		if got := get(web, host); got != want {
			t.Errorf("%s: got %q, want %q", host, got, want)
		}
	}

	// A new hostname list on the open session takes effect without closing the port.
	send1(fwd(20000, "new.test"))
	for host, want := range map[string]string{"new.test": "200 one new.test 127.0.0.1", "both.test": "200 two both.test 127.0.0.1", "a.test": "421 "} {
		if got := get(web, host); got != want {
			t.Errorf("after the update, %s: got %q, want %q", host, got, want)
		}
	}

	// One instance leaving does not touch the other.
	end2()
	eventually(t, "two gone", "421 ", func() string { return get(web, "b.test") })
	if got := get(web, "new.test"); !strings.HasPrefix(got, "200 one") {
		t.Errorf("one after two left: %q", got)
	}
}

func TestEditConfig(t *testing.T) {
	dir := t.TempDir()
	path, tun := filepath.Join(dir, "config.json"), filepath.Join(dir, "tunnel.json")
	if err := editConfig(path, "", "", true, 0); err == nil {
		t.Error("listed a config that does not exist")
	}
	c := newTestCMDdy(t, "home", 4500)
	writeTunnel(t, tun, c.entry)
	check(t, editConfig(path, tun, "", false, 0)) // creates the file with the tunnel's port
	f := must(portagent.LoadFile(path))
	if f.Port != 4500 || len(f.Tunnels) != 1 || f.Tunnels[0].Name != "home" {
		t.Fatalf("created %+v", f)
	}
	c2 := newTestCMDdy(t, "work", 9999)
	writeTunnel(t, tun, c2.entry)
	check(t, editConfig(path, tun, "", true, 0))
	if f = must(portagent.LoadFile(path)); f.Port != 4500 || len(f.Tunnels) != 2 {
		t.Fatalf("a second import changed the port or replaced the first: %+v", f)
	}
	check(t, editConfig(path, "", "home", false, 0))
	if f = must(portagent.LoadFile(path)); len(f.Tunnels) != 1 || f.Tunnels[0].Name != "work" {
		t.Fatalf("after --remove: %+v", f)
	}
}

// A WebSocket agent takes CMDdy on any path, directly or through a proxy, and its port can
// be a forwarded port too.
func TestWebSocketAgent(t *testing.T) {
	port, raw := freePort(t, "tcp"), freePort(t, "tcp")
	one, two := newTestCMDdy(t, "one", port), newTestCMDdy(t, "two", port)
	f := portagent.File{Port: port}
	for _, c := range []*testCMDdy{one, two} {
		c.entry.Config = portagent.Config{Transport: portagent.TransportWebSocket, Port: port, HostKey: c.entry.HostKey, ClientKey: c.entry.ClientKey}
		f.Import(c.entry)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	check(t, f.Save(path))
	src := must(loadSource(path))
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, src, port) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("agent: %v", err)
		}
	}()
	eventually(t, "the agent's own page", "404 404 page not found\n", func() string { return get(port, "x.test") })

	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port), Path: "/moved"}))
	defer proxy.Close()
	dial := func(c *testCMDdy, u, name string) (func([]portagent.Forward) []portagent.ForwardStatus, func()) {
		t.Helper()
		dctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		ln := portagent.NewConnListener()
		t.Cleanup(func() { _ = ln.Close() })
		c.answer(ln)
		conn := must(portagent.DialWebSocket(dctx, u, must(portagent.AgentID(c.entry.HostKey)), name))
		return c.session(t, conn, map[int]*portagent.ConnListener{20000: ln})
	}
	send1, end1 := dial(one, fmt.Sprintf("wss://127.0.0.1:%d/any/path?x=1", port), portagent.DirectName("127.0.0.1"))
	send2, _ := dial(two, strings.Replace(proxy.URL, "https:", "wss:", 1)+"/tunnel", "")
	fwd := func(host string, extra ...portagent.Forward) []portagent.Forward {
		return append([]portagent.Forward{{Proto: "tcp", Port: port, VPort: 20000, ByHost: true, Hosts: []string{host}}}, extra...)
	}
	for _, st := range append(send1(fwd("a.test", portagent.Forward{ID: 1, Proto: "tcp", Bind: "127.0.0.1", Port: raw, VPort: 20000})), send2(fwd("b.test"))...) {
		if !st.OK {
			t.Fatalf("forward %+v", st)
		}
	}
	for host, want := range map[string]string{"a.test": "200 one a.test 127.0.0.1", "b.test": "200 two b.test 127.0.0.1"} {
		if got := get(port, host); got != want {
			t.Errorf("%s: got %q, want %q", host, got, want)
		}
	}
	if got := get(raw, "any.test"); got != "200 one any.test 127.0.0.1" {
		t.Errorf("a port of its own: %q", got)
	}

	// One CMDdy leaving closes its ports only, and it can come back on the shared port.
	end1()
	eventually(t, "its own port", "closed", func() string { return get(raw, "any.test") })
	if got := get(port, "b.test"); got != "200 two b.test 127.0.0.1" {
		t.Errorf("two after one left: %q", got)
	}
	send1, _ = dial(one, fmt.Sprintf("wss://127.0.0.1:%d", port), portagent.DirectName("127.0.0.1"))
	send1(fwd("a.test"))
	eventually(t, "one again", "200 one a.test 127.0.0.1", func() string { return get(port, "a.test") })
}

// Importing tunnel.json into itself turns it into a config file with that tunnel.
func TestImportIntoItself(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tunnel.json")
	writeTunnel(t, path, newTestCMDdy(t, "home", 4500).entry)
	check(t, editConfig(path, path, "", false, 0))
	if f := must(portagent.LoadFile(path)); f.Port != 4500 || len(f.Tunnels) != 1 || f.Tunnels[0].Name != "home" {
		t.Fatalf("config %+v", f)
	}
}

func TestCheckArgs(t *testing.T) {
	if err := checkArgs(nil); err != nil {
		t.Error(err)
	}
	if err := checkArgs([]string{"./tunnel.json"}); err == nil {
		t.Error("a file without an option was accepted")
	}
}

func writeTunnel(t *testing.T, path string, e portagent.TunnelEntry) {
	t.Helper()
	b := must(json.Marshal(portagent.TunnelFile{Version: portagent.FileVersion, TunnelEntry: e}))
	check(t, os.WriteFile(path, b, 0o600))
}

func TestServiceArgs(t *testing.T) {
	for _, c := range []struct {
		port, keep int
		config     bool
		want       string
	}{{0, 0, false, ""}, {0, 8443, false, " --port 8443"}, {5, 8443, false, " --port 5"},
		{0, 8443, true, " --config " + systemConfig()}, {5, 0, true, " --config " + systemConfig() + " --port 5"}} {
		if got := argString(serviceArgs(c.port, c.keep, c.config)); got != c.want {
			t.Errorf("serviceArgs(%d, %d, %v) = %q, want %q", c.port, c.keep, c.config, got, c.want)
		}
	}
}
