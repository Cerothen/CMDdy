package caddyfile

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/opnsense"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

func testWebPorts() *opnsense.WebPorts {
	return &opnsense.WebPorts{HTTPPort: 80, HTTPSPort: 443, GUI: opnsense.GUI{Scheme: "https", Port: 7443,
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("fd00::1")},
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/64")}}}
}

// The ports set in OPNsense win over CMDdy's, and the web GUI is served only to visitors who
// connect to a LAN address from a LAN network, on the listeners the other sites use.
func TestOPNsenseWebPorts(t *testing.T) {
	t.Parallel()
	db, gen, _ := buildScenario(t)
	gen.SetDefaultPorts(10080, 10443)
	gs, _ := db.GetGlobalSettings()
	gs.HTTPPort, gs.HTTPSPort = 8080, 8443
	if err := db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	gen.SetOPNsense(testWebPorts())
	if hp, sp := gen.MainPorts(); hp != 80 || sp != 443 {
		t.Fatalf("ports %d %d", hp, sp)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []struct{ site, ip string }{{"192.168.1.1", "192.168.1.1"}, {"[fd00::1]", "fd00::1"}} {
		_, block, ok := strings.Cut(out, "\nhttps://"+addr.site+" {\n")
		if !ok {
			t.Fatalf("no site for %s:\n%s", addr.site, out)
		}
		block, _, _ = strings.Cut(block, "\n}\n")
		for _, want := range []string{
			"tls internal",
			"vars {http.request.local.host} " + addr.ip + "\n\t\tremote_ip 192.168.1.0/24 fd00::/64\n\t\tnot remote_ip 192.168.1.1 fd00::1\n",
			"handle @cmddy_opnsense_lan {",
			"reverse_proxy https://127.0.0.1:7443 {\n\t\t\theader_up X-Forwarded-For {http.request.remote.host}",
			"handle {\n\t\tabort\n\t}",
			"redir @cmddy_opnsense_lan https://" + addr.site + ":7443{http.request.orig_uri} 302",
		} {
			if !strings.Contains(block, want) {
				t.Errorf("%s: missing %q in\n%s", addr.site, want, block)
			}
		}
		if strings.Contains(block, "\tbind ") {
			t.Error("a listener of its own would hide the other sites on the LAN address")
		}
		if n := strings.Count(block, "reverse_proxy"); n != 1 {
			t.Errorf("%d proxies in the block", n)
		}
	}
	if bin := testcaddy.Path(testcaddy.Full, "CADDY_FULL_BIN"); bin != "" {
		if res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput(); err != nil {
			t.Fatalf("caddy rejects it: %v\n%s", err, res)
		}
	}
	gen.SetOPNsense(nil)
	if out, _ = gen.Render(); strings.Contains(out, "cmddy_opnsense") {
		t.Error("the host stays after the option is turned off")
	}
}

// Some VPNs open connections to the LAN address from the firewall itself. They are let in
// only when allowed, and never when a proxy passed them on.
func TestOPNsenseVPNOnLAN(t *testing.T) {
	t.Parallel()
	_, gen, _ := buildScenario(t)
	for _, allow := range []bool{false, true} {
		w := testWebPorts()
		w.GUI.AllowSelf = allow
		gen.SetOPNsense(w)
		out, err := gen.Render()
		if err != nil {
			t.Fatal(err)
		}
		want := "vars {http.request.local.host} 192.168.1.1\n\t\tremote_ip 192.168.1.1\n\t\theader !X-Forwarded-For\n"
		if strings.Contains(out, want) != allow || strings.Contains(out, "handle @cmddy_opnsense_vpn") != allow {
			t.Errorf("allowed %v:\n%s", allow, out)
		}
		if bin := testcaddy.Path(testcaddy.Full, "CADDY_FULL_BIN"); bin != "" {
			if res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput(); err != nil {
				t.Fatalf("caddy rejects it: %v\n%s", err, res)
			}
		}
	}
}

// An HTTP web GUI shows on both ports. For an HTTPS one port 80 only redirects.
func TestOPNsenseGUIScheme(t *testing.T) {
	t.Parallel()
	_, gen, _ := buildScenario(t)
	for scheme, want := range map[string]string{"http": "reverse_proxy http://127.0.0.1:7443", "https": "redir https://192.168.1.1{uri} 302"} {
		w := testWebPorts()
		w.GUI.Scheme = scheme
		gen.SetOPNsense(w)
		out, err := gen.Render()
		if err != nil {
			t.Fatal(err)
		}
		_, block, _ := strings.Cut(out, "\nhttp://192.168.1.1 {\n")
		block, _, _ = strings.Cut(block, "\n}\n")
		if !strings.Contains(block, want) || !strings.Contains(block, "not remote_ip 192.168.1.1") || !strings.Contains(block, "handle {\n\t\tabort") {
			t.Errorf("%s: missing %q or a check in\n%s", scheme, want, block)
		}
		if strings.Contains(block, "reverse_proxy") != (scheme == "http") {
			t.Errorf("%s: wrong answer on port 80\n%s", scheme, block)
		}
		if bin := testcaddy.Path(testcaddy.Full, "CADDY_FULL_BIN"); bin != "" {
			if res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput(); err != nil {
				t.Fatalf("caddy rejects it: %v\n%s", err, res)
			}
		}
	}
}

// A host from before the option was turned on keeps its address: two sites with the same
// address would make Caddy refuse the whole configuration.
func TestOPNsenseAddressTaken(t *testing.T) {
	t.Parallel()
	db, gen, _ := buildScenario(t)
	gen.SetOPNsense(testWebPorts())
	if !gen.OPNsenseAddress("192.168.1.1") || !gen.OPNsenseAddress("[fd00::1]") || !gen.OPNsenseAddress("192.168.1.1:443") ||
		gen.OPNsenseAddress("192.168.1.2") || gen.OPNsenseAddress("app.example.com") {
		t.Error("OPNsenseAddress")
	}
	if _, err := db.CreateHost(&models.Host{Name: "old", Hostnames: "192.168.1.1", Type: "reverse_proxy", Enabled: true,
		Port443: true, DestScheme: "http", DestHost: "10.0.0.2", DestPort: "80", TLSMode: "internal"}); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "# WARNING: the OPNsense web GUI is not served on 192.168.1.1") || !strings.Contains(out, "https://[fd00::1] {") {
		t.Errorf("conflict not handled:\n%s", out)
	}
}
