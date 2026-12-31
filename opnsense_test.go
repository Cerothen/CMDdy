package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/opnsense"
)

// Turning the option on and off moves the hosts' main ports along, and nothing else.
func TestApplyOPNsenseMovesPorts(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	db, err := database.New(filepath.Join(dir, "cmddy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h := models.Host{Name: "app", Hostnames: "app.example.com", Type: "reverse_proxy", Enabled: true, DestScheme: "http", DestHost: "10.0.0.2", DestPort: "80",
		Listeners: []models.Listener{{Enabled: true, Scheme: "https", Port: "10443"}, {Enabled: true, Scheme: "https", Port: "9000"}}}
	if err := h.NormalizeEndpoints("10080", "10443"); err != nil {
		t.Fatal(err)
	}
	id, err := db.CreateHost(&h)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ClearAllPending(); err != nil {
		t.Fatal(err)
	}
	ts := db.GetTunnelSettings()
	ts.Forwards = []models.TunnelForward{{Protocol: "tcp", RemotePort: 80, LocalPort: 10080}, {Protocol: "tcp", RemotePort: 443, LocalPort: 10443},
		{Protocol: "tcp", RemotePort: 9000, LocalPort: 9000}, {Protocol: "tcp", RemotePort: 8443, LocalPort: 10443, DestHost: "192.168.1.5"}}
	if err := db.SaveTunnelSettingsQuiet(ts); err != nil {
		t.Fatal(err)
	}
	start := func(wantHTTPS int, wantPort string) {
		t.Helper()
		gen := caddyfile.New(db, dir)
		gen.SetDefaultPorts(10080, 10443)
		if err := applyOPNsense(cfg, gen, db); err != nil {
			t.Fatal(err)
		}
		if _, sp := gen.MainPorts(); sp != wantHTTPS {
			t.Errorf("HTTPS port %d, want %d", sp, wantHTTPS)
		}
		got, err := db.GetHost(id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Listeners[0].Port != wantPort || !got.Port443 || got.CustomPorts != "9000" || got.Pending {
			t.Errorf("host: %+v port443=%v custom=%q pending=%v", got.Listeners, got.Port443, got.CustomPorts, got.Pending)
		}
		hp, sp := gen.MainPorts()
		f := db.GetTunnelSettings().Forwards
		if len(f) != 4 || f[0].LocalPort != hp || f[1].LocalPort != sp || f[2].LocalPort != 9000 || f[3].LocalPort != 10443 {
			t.Errorf("tunnel forwards with Caddy on %d/%d: %+v", hp, sp, f)
		}
	}
	start(10443, "10443")
	file := filepath.Join(dir, opnsense.FileName)
	if err := os.WriteFile(file, []byte(`{"http_port":80,"https_port":443,"gui":{"scheme":"https","port":7443,"addresses":["192.168.1.1"],"networks":["192.168.1.0/24"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	start(443, "443")
	start(443, "443")
	// The option was turned on by a version that left the tunnel on the old ports: they are
	// moved once, also when Settings > Caddy names other ports than the package's.
	if err := db.SaveTunnelSettingsQuiet(ts); err != nil {
		t.Fatal(err)
	}
	if err := db.SetState(database.StateOPNsenseTunnelPorts, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetMainPorts(80, 443); err != nil {
		t.Fatal(err)
	}
	start(443, "443")
	if err := db.SetMainPorts(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	start(10443, "10443")
}

func TestCLIOPNsenseCheck(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("username: admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code, ok := runSubcommand([]string{"opnsense-check", "--config", cfg, "--datadir", dir}, &out, &errb); !ok || code != 0 {
		t.Fatalf("code %d ok %v: %s", code, ok, errb.String())
	}
	if !strings.Contains(out.String(), `"pending":`) || !strings.Contains(out.String(), `"auto_start":`) {
		t.Errorf("output %q", out.String())
	}
}
