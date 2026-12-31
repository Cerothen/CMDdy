//go:build e2e

package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// These tests build real port agents through CMDdy, run them on this machine and send
// traffic to their public ports. Visitors connect from visitorIP, so an address other
// than 127.0.0.1 in Caddy proves that it came through the tunnel.
const visitorIP = "127.0.0.2"

var platform = runtime.GOOS + "-" + runtime.GOARCH

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// eventually retries f until it returns want.
func eventually(t *testing.T, what, want string, timeout time.Duration, f func() string) {
	t.Helper()
	got := ""
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if got = f(); got == want {
			return
		}
	}
	t.Fatalf("%s: got %q, want %q", what, got, want)
}

// fetch requests a page from an agent's public port as a visitor.
func fetch(scheme, host string, port int) string {
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(visitorIP)}}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // Caddy's internal CA
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
		}}}
	resp, err := c.Get(scheme + "://" + host + "/")
	if err != nil {
		return "error"
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return fmt.Sprintf("%d %s", resp.StatusCode, b)
}

const visitorOK = "200 backend ok path=/ xff=" + visitorIP

// waitJob waits for an agent build and fails the test if it failed.
func (e *env) waitJob(path string) {
	e.t.Helper()
	for end := time.Now().Add(8 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		var st struct {
			Running    bool
			Error, Log string
		}
		e.getJSON(path, &st)
		if st.Error != "" {
			e.t.Fatalf("agent build: %s\n%s", st.Error, st.Log)
		}
		if !st.Running {
			return
		}
	}
	e.t.Fatal("the agent build did not finish")
}

// download saves an API file and returns its path.
func (e *env) download(path, name string) string {
	e.t.Helper()
	c, b := e.do(http.MethodGet, path, nil)
	if c != http.StatusOK {
		e.t.Fatalf("GET %s: %d %s", path, c, b)
	}
	out := filepath.Join(e.t.TempDir(), name)
	if err := os.WriteFile(out, b, 0o700); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// createAgent adds an agent on this machine and returns its id.
func (e *env) createAgent(body map[string]any) int64 {
	e.t.Helper()
	body["host"] = "127.0.0.1"
	c, b := e.do(http.MethodPost, "/api/settings/tunnel/agents", body)
	var res struct {
		Agents []struct {
			ID int64 `json:"id"`
		} `json:"agents"`
	}
	_ = json.Unmarshal(b, &res)
	if c != http.StatusOK || len(res.Agents) == 0 {
		e.t.Fatalf("create agent: %d %s", c, b)
	}
	return res.Agents[len(res.Agents)-1].ID
}

// tunnel saves the tunnel settings with changes and applies them to Caddy, which has to
// accept the PROXY header on the ports the tunnel feeds.
func (e *env) tunnel(changes map[string]any) {
	e.t.Helper()
	var cur struct {
		Settings map[string]any `json:"settings"`
	}
	e.getJSON("/api/settings/tunnel", &cur)
	for k, v := range changes {
		cur.Settings[k] = v
	}
	e.put("/api/settings/tunnel", cur.Settings)
	e.apply()
}

func forward(proto string, remote, local int) map[string]any {
	return map[string]any{"protocol": proto, "remote_bind": "0.0.0.0", "remote_port": remote, "local_port": local}
}

// secureHost serves name over HTTP and HTTPS with a certificate of Caddy's internal CA.
func (e *env) secureHost(name string) {
	e.t.Helper()
	e.createHost(name, map[string]any{"port_443": true, "tls_mode": "internal", "force_https": false})
}

// runAgent starts an agent program and returns a function that stops it.
func runAgent(t *testing.T, bin string, args ...string) (stop func()) {
	t.Helper()
	log, err := os.Create(filepath.Join(t.TempDir(), "agent.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(func() {
		stop()
		log.Close()
		if t.Failed() {
			b, _ := os.ReadFile(log.Name())
			t.Logf("agent log:\n%s", b)
		}
	})
	return stop
}

// restoreBackup downloads a full backup of e and unpacks it as a new install, the way its
// README says.
func (e *env) restoreBackup() install {
	e.t.Helper()
	c, b := e.do(http.MethodGet, "/api/backup", nil)
	if c != http.StatusOK {
		e.t.Fatalf("backup: %d %s", c, b)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		e.t.Fatal(err)
	}
	dir := e.t.TempDir()
	if err := os.CopyFS(dir, zr); err != nil {
		e.t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "build")); err == nil {
		e.t.Error("the backup holds the build folder, with the agents' compiled-in keys")
	}
	in := e.install
	in.config, in.dataDir = filepath.Join(dir, "config.yaml"), filepath.Join(dir, "data")
	return in
}

func buildH3Client(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "h3get")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Dir = filepath.Join("..", "h3get")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build h3get: %v\n%s", err, out)
	}
	return bin
}

func h3(bin, host string, port int) string {
	out, err := exec.Command(bin, fmt.Sprintf("127.0.0.1:%d", port), host, "/").Output()
	if err != nil {
		return "error"
	}
	s, _, _ := strings.Cut(string(out), " xff=")
	return s
}

const h3OK = "200 HTTP/3.0 backend ok path=/"

// A dedicated agent forwards HTTP, HTTPS, HTTP/3 and plain UDP, and the tunnel comes back
// after the agent restarts.
func TestPortTunnelDedicatedAgent(t *testing.T) {
	e := start(t)
	h3get := buildH3Client(t)
	e.secureHost("one.e2e.test")

	// A UDP service that is not Caddy.
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(append([]byte("echo "), b[:n]...), from)
		}
	}()

	wg, web, secure, udp := freeUDPPort(t), freePort(t), freePort(t), freeUDPPort(t)
	id := e.createAgent(map[string]any{"name": "Dedicated", "os_arch": platform, "udp_port": wg})
	base := fmt.Sprintf("/api/settings/tunnel/agents/%d", id)
	e.waitJob(base + "/build")
	bin := e.download(base+"/download", "agent")
	stop := runAgent(t, bin)
	e.tunnel(map[string]any{"enabled": true, "client": "wg_agent", "pass_client_ip": true, "forwards": []any{
		forward("tcp", web, e.httpPort), forward("tcp", secure, e.httpsPort), forward("udp", secure, e.httpsPort),
		forward("udp", udp, echo.LocalAddr().(*net.UDPAddr).Port)}})

	eventually(t, "HTTP", visitorOK, 90*time.Second, func() string { return fetch("http", "one.e2e.test", web) })
	eventually(t, "HTTPS", visitorOK, 20*time.Second, func() string { return fetch("https", "one.e2e.test", secure) })
	eventually(t, "HTTP/3", h3OK, 30*time.Second, func() string { return h3(h3get, "one.e2e.test", secure) })
	eventually(t, "UDP", "echo hello", 20*time.Second, func() string {
		c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udp))
		if err != nil {
			return "error"
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("hello"))
		b := make([]byte, 64)
		n, _ := c.Read(b)
		return string(b[:n])
	})

	stop()
	if got := fetch("http", "one.e2e.test", web); got != "error" {
		t.Fatalf("the port still answers without the agent: %q", got)
	}
	time.Sleep(5 * time.Second) // CMDdy sends packets nobody receives
	runAgent(t, bin)
	eventually(t, "HTTP after an agent restart", visitorOK, 3*time.Minute, func() string { return fetch("http", "one.e2e.test", web) })

	// A backup restored elsewhere reaches the same agent without building it again.
	in := e.restoreBackup()
	e.stop()
	eventually(t, "HTTP with CMDdy stopped", "error", 30*time.Second, func() string { return fetch("http", "one.e2e.test", web) })
	in.run(t)
	eventually(t, "HTTP after a restore", visitorOK, 3*time.Minute, func() string { return fetch("http", "one.e2e.test", web) })
	eventually(t, "HTTP/3 after a restore", h3OK, 30*time.Second, func() string { return h3(h3get, "one.e2e.test", secure) })
}

// A WebSocket agent carries HTTP and HTTPS over one TCP port, which is also the public HTTPS
// port, and CMDdy comes back after the agent restarts.
func TestPortTunnelWebSocketAgent(t *testing.T) {
	e := start(t)
	e.secureHost("one.e2e.test")
	web, secure := freePort(t), freePort(t)
	id := e.createAgent(map[string]any{"name": "WebSocket", "os_arch": platform, "udp_port": secure, "transport": "websocket"})
	base := fmt.Sprintf("/api/settings/tunnel/agents/%d", id)
	e.waitJob(base + "/build")
	bin := e.download(base+"/download", "agent")
	stop := runAgent(t, bin)
	e.tunnel(map[string]any{"enabled": true, "client": "wg_agent", "pass_client_ip": true, "forwards": []any{
		forward("tcp", web, e.httpPort), forward("tcp", secure, e.httpsPort), forward("udp", secure, e.httpsPort)}})
	check := func(when string) {
		t.Helper()
		eventually(t, "HTTP "+when, visitorOK, 90*time.Second, func() string { return fetch("http", "one.e2e.test", web) })
		eventually(t, "HTTPS "+when, visitorOK, 20*time.Second, func() string { return fetch("https", "one.e2e.test", secure) })
	}
	check("at first")
	stop()
	if got := fetch("http", "one.e2e.test", web); got != "error" {
		t.Fatalf("the port still answers without the agent: %q", got)
	}
	runAgent(t, bin)
	check("after an agent restart")
}

// upgradeFrom is the first release with port agents.
const upgradeFrom = "v2026.12.21.1400"

// An agent built and connected by an earlier release keeps working after CMDdy is upgraded.
func TestPortTunnelUpgrade(t *testing.T) {
	old := t.TempDir()
	tar := exec.Command("git", "archive", upgradeFrom)
	tar.Dir = filepath.Join("..", "..")
	src, err := tar.Output()
	if err != nil {
		if os.Getenv("CMDDY_TEST_CADDY_REQUIRED") != "" {
			t.Fatalf("git archive %s: %v (fetch the tags)", upgradeFrom, err)
		}
		t.Skipf("no %s tag in this checkout", upgradeFrom)
	}
	untar := exec.Command("tar", "-x", "-C", old)
	untar.Stdin = bytes.NewReader(src)
	if out, err := untar.CombinedOutput(); err != nil {
		t.Fatalf("tar: %v\n%s", err, out)
	}
	in := newInstall(t, buildCMDdy(t, old))
	e := in.run(t)
	e.secureHost("one.e2e.test")
	wg, web, secure := freeUDPPort(t), freePort(t), freePort(t)
	id := e.createAgent(map[string]any{"name": "Before", "os_arch": platform, "udp_port": wg})
	base := fmt.Sprintf("/api/settings/tunnel/agents/%d", id)
	e.waitJob(base + "/build")
	runAgent(t, e.download(base+"/download", "agent"))
	e.tunnel(map[string]any{"enabled": true, "client": "wg_agent", "pass_client_ip": true, "forwards": []any{
		forward("tcp", web, e.httpPort), map[string]any{"protocol": "tcp", "remote_bind": "0.0.0.0", "remote_port": secure,
			"local_port": e.httpsPort, "note": "only here", "agents": []int64{id}}}})
	eventually(t, "HTTP before the upgrade", visitorOK, 90*time.Second, func() string { return fetch("http", "one.e2e.test", web) })
	type state struct {
		Settings struct {
			Client   string
			Forwards []map[string]any
		}
	}
	var before, after state
	e.getJSON("/api/settings/tunnel", &before)
	e.stop()

	in.bin = buildCMDdy(t, filepath.Join("..", ".."))
	e = in.run(t)
	e.getJSON("/api/settings/tunnel", &after)
	if len(before.Settings.Forwards) != 2 || !reflect.DeepEqual(before, after) {
		t.Errorf("tunnel settings changed:\nbefore %+v\nafter  %+v", before, after)
	}
	var list struct {
		Agents []struct {
			Name, Kind string
			OutOfSync  bool `json:"out_of_sync"`
			HasBuild   bool `json:"has_build"`
		}
	}
	e.getJSON("/api/settings/tunnel/wg", &list)
	if len(list.Agents) != 1 || list.Agents[0].Name != "Before" || list.Agents[0].Kind != "dedicated" || list.Agents[0].OutOfSync || !list.Agents[0].HasBuild {
		t.Errorf("agents after the upgrade: %+v", list.Agents)
	}
	if b, _ := filepath.Glob(filepath.Join(in.dataDir, "*.pre-v*.bak")); len(b) == 0 {
		t.Error("no database backup was made before the upgrade")
	}
	eventually(t, "HTTP after the upgrade", visitorOK, 3*time.Minute, func() string { return fetch("http", "one.e2e.test", web) })
	eventually(t, "HTTPS after the upgrade", visitorOK, 30*time.Second, func() string { return fetch("https", "one.e2e.test", secure) })
	e.apply()
	eventually(t, "HTTP after an apply", visitorOK, 60*time.Second, func() string { return fetch("http", "one.e2e.test", web) })
}

// Two separate CMDdy instances use one shared agent: one UDP port, one public port per
// protocol, and the hostname picks the instance.
func TestPortTunnelSharedAgent(t *testing.T) {
	h3get := buildH3Client(t)
	wg, web, secure := freeUDPPort(t), freePort(t), freePort(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	names := []string{"one.e2e.test", "two.e2e.test"}
	var bin string
	var envs []*env
	for i, name := range names {
		e := start(t)
		envs = append(envs, e)
		e.secureHost(name)
		id := e.createAgent(map[string]any{"name": "Shared", "kind": "shared", "udp_port": wg})
		if i == 0 {
			bin = e.sharedAgent()
		}
		tunnel := e.download(fmt.Sprintf("/api/settings/tunnel/agents/%d/config", id), "tunnel.json")
		if out, err := exec.Command(bin, "--config", cfg, "--import", tunnel).CombinedOutput(); err != nil {
			t.Fatalf("import: %v\n%s", err, out)
		}
		if i == 0 {
			runAgent(t, bin, "--config", cfg)
		}
		// The second instance joins while the agent serves the first.
		e.tunnel(map[string]any{"enabled": true, "client": "wg_agent", "pass_client_ip": true, "forwards": []any{
			forward("tcp", web, e.httpPort), forward("tcp", secure, e.httpsPort), forward("udp", secure, e.httpsPort)}})
		eventually(t, "HTTP "+name, visitorOK, 90*time.Second, func() string { return fetch("http", name, web) })
	}
	check := func(names ...string) {
		t.Helper()
		for _, name := range names {
			eventually(t, "HTTP "+name, visitorOK, 30*time.Second, func() string { return fetch("http", name, web) })
			eventually(t, "HTTPS "+name, visitorOK, 30*time.Second, func() string { return fetch("https", name, secure) })
			eventually(t, "HTTP/3 "+name, h3OK, 30*time.Second, func() string { return h3(h3get, name, secure) })
		}
	}
	check(names...)

	// A host added later is announced on Apply, and only its instance serves it.
	envs[1].secureHost("late.e2e.test")
	envs[1].apply()
	check("late.e2e.test")

	// One instance leaving doesn't disturb the other.
	envs[0].tunnel(map[string]any{"enabled": false})
	eventually(t, "HTTP of an instance that left", "error", 60*time.Second, func() string { return fetch("http", names[0], web) })
	check(names[1])
}

// sharedAgent builds the generic agent twice: the second time it comes from the cache.
func (e *env) sharedAgent() string {
	e.t.Helper()
	base := "/api/settings/tunnel/shared-agent/" + platform
	built := func() time.Time {
		e.t.Helper()
		if c, b := e.do(http.MethodPost, base+"/build", nil); c != http.StatusOK {
			e.t.Fatalf("build the shared agent: %d %s", c, b)
		}
		e.waitJob(base + "/build")
		files, _ := filepath.Glob(filepath.Join(e.dataDir, "build", "agents", "cache", "*", "*"+platform+"*"))
		if len(files) != 1 {
			e.t.Fatalf("cached agents: %v", files)
		}
		fi, err := os.Stat(files[0])
		if err != nil {
			e.t.Fatal(err)
		}
		return fi.ModTime()
	}
	if first := built(); !built().Equal(first) {
		e.t.Error("the shared agent was built again instead of reused")
	}
	return e.download(base+"/download", "agent")
}

// With WireGuard (SSH Controlled) CMDdy uploads the agent over SSH and runs it there.
func TestPortTunnelSSHControlled(t *testing.T) {
	e := start(t)
	e.secureHost("one.e2e.test")
	home := t.TempDir()
	sshPort := sshServer(t, home)
	web, wgPort := freePort(t), freeUDPPort(t)
	e.tunnel(map[string]any{"enabled": true, "client": "wg_ssh", "host": "127.0.0.1", "port": sshPort, "user": "tun",
		"auth": "password", "password": "e2e-ssh-pw", "wg_port": wgPort, "pass_client_ip": true,
		"forwards": []any{forward("tcp", web, e.httpPort)}})
	eventually(t, "HTTP", visitorOK, 8*time.Minute, func() string { return fetch("http", "one.e2e.test", web) })
	// WireGuard uses the configured UDP port, not the SSH port number.
	var st struct {
		Agents []struct {
			Endpoint string `json:"endpoint"`
		} `json:"agents"`
	}
	if _, b := e.do("GET", "/api/settings/tunnel/status", nil); json.Unmarshal(b, &st) != nil || len(st.Agents) != 1 ||
		st.Agents[0].Endpoint != fmt.Sprintf("127.0.0.1:%d", wgPort) {
		t.Errorf("WireGuard endpoint, want UDP port %d: %s", wgPort, b)
	}
	if f, _ := filepath.Glob(filepath.Join(home, ".cache", "cmddy", "cmddy-port-agent-*")); len(f) != 1 {
		t.Errorf("uploaded agents: %v", f)
	}
	// Turning the tunnel off stops the uploaded agent.
	e.tunnel(map[string]any{"enabled": false})
	eventually(t, "HTTP with the tunnel off", "error", 30*time.Second, func() string { return fetch("http", "one.e2e.test", web) })
}

// sshServer runs commands for password logins with home as their home folder.
func sshServer(t *testing.T, home string) int {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	conf := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if string(pw) != "e2e-ssh-pw" {
			return nil, fmt.Errorf("wrong password")
		}
		return nil, nil
	}}
	conf.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ln.Close() })
	session := func(ch ssh.Channel, reqs <-chan *ssh.Request) {
		defer ch.Close()
		for r := range reqs {
			var p struct{ Command string }
			if r.Type != "exec" || ssh.Unmarshal(r.Payload, &p) != nil {
				_ = r.Reply(false, nil)
				continue
			}
			_ = r.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			cmd := exec.CommandContext(ctx, "sh", "-c", p.Command)
			cmd.Env = append(os.Environ(), "HOME="+home)
			cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
			in, err := cmd.StdinPipe()
			if err == nil {
				err = cmd.Start()
			}
			if err == nil {
				go func() { _, _ = io.Copy(in, ch); in.Close() }()
				err = cmd.Wait()
			}
			var st struct{ Status uint32 }
			if err != nil {
				st.Status = 1
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(&st))
			return
		}
	}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				_, chans, reqs, err := ssh.NewServerConn(raw, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "sessions only")
						continue
					}
					if ch, rs, err := nc.Accept(); err == nil {
						go session(ch, rs)
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}
