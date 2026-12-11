package caddyfile

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

func TestHTTPPortsFromBody(t *testing.T) {
	t.Parallel()
	body := "(snip) {\n\tfoo\n}\n\na.example.com, http://b.example.com {\n}\n:8080 {\n}\nhttps://c.example.com:9443 {\n}\n# x {\n"
	got := httpPortsFromBody(body, "80", "443")
	for _, p := range []string{"80", "443", "udp/443", "8080", "9443", "udp/9443"} {
		if !got[p] {
			t.Errorf("missing %s: %v", p, got)
		}
	}
	if len(got) != 6 {
		t.Errorf("extra ports: %v", got)
	}
	if got := httpPortsFromBody("http://x.example.com {\n}\n", "80", "443"); got["443"] || !got["80"] {
		t.Errorf("http only: %v", got)
	}
}

func TestL4CatchAll(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		m, sni, re, custom string
		want               bool
	}{
		{"any", "", "", "", true}, {"", "", "", "", true}, {"tls", "", "", "", true}, {"tls", "a.example.com", "", "", false},
		{"http", "", "", "", true}, {"http", "x.example.com", "", "", false}, {"ssh", "", "", "", false}, {"rdp", "", "", "", false},
		{"regexp", "", "", "", true}, {"regexp", "", "^x", "", false}, {"custom", "", "", "", true}, {"custom", "", "", "ssh", false},
	} {
		if got := L4CatchAll(c.m, c.sni, "", c.re, c.custom); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

// An L4 host on a port the HTTP sites use becomes a layer4 listener wrapper of that
// server (before tls); its other ports stay layer4 servers.
func TestL4SharedPortWrapper(t *testing.T) {
	t.Parallel()
	db, gen, _ := buildScenario(t)
	id, err := db.CreateHost(&models.Host{Name: "SSH via 443", Type: "l4", Enabled: true, L4Protocol: "tcp", Port443: true, CustomPorts: "2222",
		L4Matcher: "ssh", DestHost: "10.0.0.10", DestPort: "22"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.CreateRoute(&models.Route{HostID: id, Type: "l4", L4Matcher: "rdp", DestHost: "10.0.0.20", DestPort: "3389"})
	if _, err := db.CreateHost(&models.Host{Name: "WG via 443", Type: "l4", Enabled: true, L4Protocol: "udp", Port443: true,
		L4Matcher: "wireguard", DestHost: "10.0.0.30", DestPort: "51820"}); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(out, "\tservers :443 {")
	if i < 0 {
		t.Fatalf("no servers :443 block:\n%s", out)
	}
	blk := out[i : i+strings.Index(out[i:], "\n\t}\n")]
	li, ti := strings.Index(blk, "layer4 {"), strings.Index(blk, "\t\t\ttls\n")
	if li < 0 || ti < li || !strings.Contains(blk, "proxy 10.0.0.10:22") || !strings.Contains(blk, "proxy 10.0.0.20:3389") {
		t.Fatalf("wrapper wrong:\n%s", blk)
	}
	if !strings.Contains(blk, "packet_conn_wrappers {") || !strings.Contains(blk, "proxy udp/10.0.0.30:51820") || strings.Contains(out, "udp/:443 {") {
		t.Errorf("UDP 443 should wrap HTTP/3's packet conn:\n%s", blk)
	}
	if !strings.Contains(out, "\t\t:2222 {") {
		t.Errorf("port 2222 should stay a layer4 server:\n%s", out)
	}
	if strings.Contains(out, "\t\t:443 {") || strings.Contains(out, "\t\t:443 :2222 {") {
		t.Errorf("443 still a layer4 server:\n%s", out)
	}
	if ps := gen.L4SharedCatchAll(&models.Host{Type: "l4", Port443: true, L4Matcher: "any", DestHost: "x"}, nil, nil); len(ps) != 1 || ps[0] != "443" {
		t.Errorf("catch-all on 443: %v", ps)
	}
	if ps := gen.L4SharedCatchAll(&models.Host{Type: "l4", CustomPorts: "2223", L4Matcher: "any", DestHost: "x"}, nil, nil); len(ps) != 0 {
		t.Errorf("catch-all on own port: %v", ps)
	}
	if bin := testcaddy.Path(testcaddy.Full, "CADDY_FULL_BIN"); bin != "" {
		if res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput(); err != nil {
			t.Fatalf("caddy rejects it: %v\n%s\n%s", err, res, out)
		}
	}
}
