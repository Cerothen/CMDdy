package handlers

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/opnsense"
)

// While OPNsense sets the web ports, CMDdy can't change them or take over the GUI's address.
func TestOPNsenseLocks(t *testing.T) {
	h, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	host := `{"name":"x","hostnames":"192.168.1.1","type":"reverse_proxy","dest_host":"10.0.0.2","dest_port":"80"}`
	if rec := doJSON(mux, "GET", "/api/status", "", admin, nil); !strings.Contains(rec.Body.String(), `"opnsense":null`) {
		t.Errorf("status without OPNsense: %s", rec.Body.String())
	}
	h.generator.SetOPNsense(&opnsense.WebPorts{HTTPPort: 80, HTTPSPort: 443, GUI: opnsense.GUI{Scheme: "https", Port: 7443,
		Addresses: []netip.Addr{netip.MustParseAddr("192.168.1.1")}, Networks: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}})
	if rec := doJSON(mux, "GET", "/api/status", "", admin, nil); !strings.Contains(rec.Body.String(), `"addresses":["192.168.1.1"]`) {
		t.Errorf("status: %s", rec.Body.String())
	}
	if rec := doJSON(mux, "PUT", "/api/settings", `{"http_port":8080}`, admin, nil); rec.Code != 409 {
		t.Errorf("port change: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(mux, "PUT", "/api/settings", `{"caddy_mem_limit":""}`, admin, nil); rec.Code != 200 {
		t.Errorf("other settings: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(mux, "POST", "/api/hosts", host, admin, nil); rec.Code != 400 || !strings.Contains(rec.Body.String(), "OPNsense") {
		t.Errorf("host on the GUI address: %d %s", rec.Code, rec.Body.String())
	}
}

// OPNsense's pages read the global statistics with a key of their own, also while the
// Statistics API is off. The key opens nothing else.
func TestOPNsenseStatsKey(t *testing.T) {
	h, mux := routeTestServer(t)
	path := filepath.Join(t.TempDir(), OPNsenseStatsKeyFile)
	if err := h.WriteOPNsenseStatsKey(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	b, _ := os.ReadFile(path)
	key := map[string]string{"Authorization": "Bearer " + strings.TrimSpace(string(b))}
	rec := doJSON(mux, "GET", "/api/stats", "", nil, key)
	var out map[string]map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 || out["global"]["caddy"] == nil || out["global"]["threats"] == nil || out["hosts"] != nil {
		t.Errorf("statistics: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(mux, "GET", "/api/hosts", "", nil, key); rec.Code != 401 {
		t.Errorf("the key opened the hosts: %d", rec.Code)
	}
	if rec := doJSON(mux, "GET", "/api/stats", "", nil, map[string]string{"Authorization": "Bearer wrong"}); rec.Code != 401 {
		t.Errorf("wrong key: %d", rec.Code)
	}
	if err := h.WriteOPNsenseStatsKey(path); err != nil {
		t.Fatal(err)
	}
	if rec := doJSON(mux, "GET", "/api/stats", "", nil, key); rec.Code != 401 {
		t.Errorf("an old key still works: %d", rec.Code)
	}
}
