package caddyfile

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/testcaddy"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestCheckSnippet(t *testing.T) {
	t.Parallel()
	ok := []string{"header X-Test 1", "handle /a {\n\trespond 200\n}", "respond \"}\" 200", "respond `{ unbalanced in quotes` 200", "# comment with }"}
	for _, s := range ok {
		if err := CheckSnippet(s); err != nil {
			t.Errorf("CheckSnippet(%q) = %v, want ok", s, err)
		}
	}
	bad := []string{"}\nevil.example.com {\n\trespond hi", "handle /a {", "respond <<EOF\n}\nEOF", "respond \"open", "a\x00b"}
	for _, s := range bad {
		if err := CheckSnippet(s); err == nil {
			t.Errorf("CheckSnippet(%q) accepted unsafe text", s)
		}
	}
}

func TestCheckHostText(t *testing.T) {
	t.Parallel()
	allowed := map[string]bool{"app.example.com": true}
	if err := checkHostText("app.example.com {\n\trespond 200\n}\n", allowed); err != nil {
		t.Fatalf("own host rejected: %v", err)
	}
	if err := checkHostText("app.example.com {\n\trespond 200\n}\nsecret.example.com {\n\trespond 200\n}\n", allowed); err == nil {
		t.Fatal("a second site block was accepted")
	}
}

func TestQuoteIfNeededNewline(t *testing.T) {
	t.Parallel()
	q := quoteIfNeeded("https://x.example/\n}\nevil {")
	if !strings.HasPrefix(q, "`") {
		t.Fatalf("value with a newline was not quoted: %q", q)
	}
	if err := CheckSnippet("redir " + q + " 302"); err != nil {
		t.Fatalf("quoted value is not one token: %v", err)
	}
}

func TestFormatACMEDNSQuotes(t *testing.T) {
	t.Parallel()
	out := formatACMEDNS("cloudflare", `{"api_token":"abc }\nevil"}`)
	if err := CheckSnippet(out); err != nil {
		t.Fatalf("acme_dns output unsafe: %v\n%s", err, out)
	}
}

func TestIsBcryptHash(t *testing.T) {
	t.Parallel()
	if !IsBcryptHash("$2a$14$" + strings.Repeat("a", 53)) {
		t.Fatal("valid hash rejected")
	}
	if IsBcryptHash("$2a$14$abc }") {
		t.Fatal("invalid hash accepted")
	}
}

func TestTunnelProxyPortsParse(t *testing.T) {
	t.Parallel()
	cf := "{\n\tservers :443 {\n\t\t" + TunnelProxyMarker + "\n\t\tlistener_wrappers {\n\t\t}\n\t}\n\tservers :8443 {\n\t\tlistener_wrappers {\n\t\t}\n\t}\n}\n"
	p := TunnelProxyPorts(cf)
	if !p[443] || p[8443] {
		t.Fatalf("got %v", p)
	}
}

func TestTunnelProxyProtocolValidates(t *testing.T) {
	t.Parallel()
	db, gen, _ := buildScenario(t)
	ts := models.DefaultTunnelSettings()
	ts.Enabled, ts.Host, ts.User, ts.KeyFile = true, "vps.example.com", "tun", "/k"
	ts.Forwards = append(ts.Forwards, models.TunnelForward{RemoteBind: "0.0.0.0", RemotePort: 8443, LocalPort: 8443}, models.TunnelForward{RemotePort: 5432, LocalPort: 5432})
	if err := db.SaveTunnelSettings(ts); err != nil {
		t.Fatal(err)
	}
	h := models.Host{Name: "Mesh", Hostnames: "mesh.example.com", Type: "reverse_proxy", Enabled: true, Port443: true, DestHost: "127.0.0.1", DestPort: "4430",
		WebSocket: true, ProxyHeaders: models.ProxyHeaders{Host: true, HostValue: "{host}", StreamCloseDelay: "1h"}}
	if _, err := db.CreateHost(&h); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ports := TunnelProxyPorts(out)
	if !ports[80] || !ports[443] || !ports[8443] || ports[5432] {
		t.Fatalf("proxy ports = %v", ports)
	}
	if !strings.Contains(out, "stream_close_delay 1h") {
		t.Fatal("stream_close_delay missing")
	}
	i := strings.Index(out, "servers :8443 {")
	if i < 0 || !strings.Contains(out[i:i+300], "proxy_protocol") || !strings.Contains(out[i:i+300], "http_redirect") {
		t.Fatalf("8443 servers block wrong:\n%s", out[i:i+300])
	}
	bin := testcaddy.Path(testcaddy.Full, "CADDY_L4_BIN")
	if bin == "" {
		return
	}
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejected the tunnel config: %v\n%s", err, res)
	}
}

func TestFormatACMEDNSCatalogue(t *testing.T) {
	t.Parallel()
	// Keys left over from another provider are dropped; the provider's own keys stay.
	out := formatACMEDNS("ovh", `{"endpoint":"ovh-eu","application_key":"ak","application_secret":"as","consumer_key":"ck","api_token":"stale"}`)
	for _, want := range []string{"acme_dns ovh {", "endpoint ovh-eu", "application_key ak", "application_secret as", "consumer_key ck"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "stale") {
		t.Errorf("stale key kept:\n%s", out)
	}
	if err := CheckSnippet(out); err != nil {
		t.Fatalf("acme_dns output unsafe: %v\n%s", err, out)
	}
	if out := formatACMEDNS("hetzner", `{"api_token":"tok"}`); !strings.Contains(out, "api_token tok") {
		t.Errorf("hetzner block: %s", out)
	}
}
