package caddyfile

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Hosts inherit the global TLS versions and on-demand TLS unless they set their own.
func TestGlobalTLSVersionsAndOnDemand(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mk := func(name, proto, od string) {
		if _, err := db.CreateHost(&models.Host{Name: name, Hostnames: name + ".example.com", Type: "reverse_proxy", Enabled: true,
			Port80: true, Port443: true, DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000", TLSMode: "global",
			TLSProtocols: proto, TLSOnDemand: od}); err != nil {
			t.Fatal(err)
		}
	}
	mk("inherit", "", "")
	mk("caddydefault", "default", "off")
	mk("own", "tls1.2-tls1.3", "on")

	gen := New(db, tmp, "http://127.0.0.1:2019")
	gen.SetOnDemandAsk("http://127.0.0.1:4444/ask")
	block := func(out, name string) string {
		i := strings.Index(out, name+".example.com")
		if i < 0 {
			t.Fatalf("no block for %s:\n%s", name, out)
		}
		j := strings.Index(out[i:], "\n}\n")
		return out[i : i+j]
	}

	// Defaults: Caddy's versions, on-demand only where the host turns it on.
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "on_demand_tls {\n\t\task http://127.0.0.1:4444/ask\n\t}") {
		t.Errorf("missing on_demand_tls ask block:\n%s", out)
	}
	if b := block(out, "inherit"); strings.Contains(b, "protocols") || strings.Contains(b, "on_demand") {
		t.Errorf("inherit host with defaults has TLS options:\n%s", b)
	}
	if b := block(out, "own"); !strings.Contains(b, "protocols tls1.2 tls1.3") || !strings.Contains(b, "on_demand") {
		t.Errorf("own host lost its settings:\n%s", b)
	}

	// Global TLS 1.3 and on-demand: inheriting hosts follow, explicit ones don't.
	if err := db.SaveTLSConfig(&models.TLSConfig{CertAuthority: "production", TLSProtocols: "tls1.3", OnDemand: true, OnDemandInterval: 60, OnDemandBurst: 5}); err != nil {
		t.Fatal(err)
	}
	if out, err = gen.Generate(); err != nil {
		t.Fatal(err)
	}
	if b := block(out, "inherit"); !strings.Contains(b, "protocols tls1.3") || !strings.Contains(b, "on_demand") {
		t.Errorf("inherit host doesn't follow the global settings:\n%s", b)
	}
	if b := block(out, "caddydefault"); strings.Contains(b, "protocols") || strings.Contains(b, "on_demand") {
		t.Errorf("host with Caddy default and on-demand off got TLS options:\n%s", b)
	}
	if !strings.Contains(out, "on_demand_tls {\n\t\task http://127.0.0.1:4444/ask\n\t}") {
		t.Errorf("Caddy rejects on_demand_tls interval/burst; CMDdy's ask endpoint enforces them:\n%s", out)
	}

	// Without the ask endpoint no host may use on_demand (Caddy refuses it).
	gen.SetOnDemandAsk("")
	if out, err = gen.Generate(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "\t\ton_demand\n") || strings.Contains(out, "\ton_demand\n") || strings.Contains(out, "on_demand_tls {") {
		t.Errorf("on_demand written without an ask endpoint:\n%s", out)
	}
}
