package handlers

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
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
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) { // Windows has no such modes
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
	// OPNsense only gives ports 80 and 443 to a Caddy that runs.
	problem := func() string {
		var m map[string]any
		_ = json.Unmarshal(doJSON(mux, "GET", "/api/stats", "", nil, key).Body.Bytes(), &m)
		s, _ := m["caddy_problem"].(string)
		return s
	}
	bin := filepath.Join(t.TempDir(), "caddy")
	h.supervisor.SetCaddyBin(bin)
	if p := problem(); p == "" {
		t.Error("no problem reported without a Caddy")
	}
	if runtime.GOOS != "windows" {
		for script, ok := range map[string]bool{"#!/bin/sh\nexit 0\n": true, "#!/bin/sh\nexit 1\n# broken\n": false} {
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { //nolint:gosec // a test executable
				t.Fatal(err)
			}
			if p := problem(); (p == "") != ok {
				t.Errorf("%q: problem %q", script, p)
			}
		}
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

// The CMDdy page in OPNsense adds this firewall's DNS services turned off, only once, and
// only with its own key. Both share the newest API key and follow the web GUI's address.
func TestOPNsenseLocalDNS(t *testing.T) {
	h, mux := routeTestServer(t)
	const url = "/api/opnsense/localdns"
	refused := func(when string) {
		t.Helper()
		for _, m := range []string{"GET", "POST"} {
			for _, auth := range []map[string]string{nil, {"Authorization": "Bearer "}, {"Authorization": "Bearer wrong"}} {
				if rec := doJSON(mux, m, url, "{}", nil, auth); rec.Code != 401 {
					t.Errorf("%s, %s with %v: %d", when, m, auth, rec.Code)
				}
			}
		}
	}
	refused("not on OPNsense")
	path := filepath.Join(t.TempDir(), OPNsenseStatsKeyFile)
	if err := h.WriteOPNsenseStatsKey(path); err != nil {
		t.Fatal(err)
	}
	refused("on OPNsense")
	b, _ := os.ReadFile(path)
	key := map[string]string{"Authorization": "Bearer " + strings.TrimSpace(string(b))}
	add := `{"provider":"opnsense_dnsmasq","key":"k1","secret":"s1","url":"https://127.0.0.1:7443","ipv4":"192.168.1.1"}`
	admin := login(t, mux, "superadmin", "secret123")
	if rec := doJSON(mux, "POST", url, add, admin, nil); rec.Code != 401 {
		t.Errorf("without the key: %d", rec.Code)
	}
	post := func(body string, code int) {
		t.Helper()
		if rec := doJSON(mux, "POST", url, body, nil, key); rec.Code != code {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body.String())
		}
	}
	list := func() []models.LocalDNSServer {
		t.Helper()
		l, err := h.db.ListLocalDNSServers()
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	post(`{"url":"https://127.0.0.1:9443"}`, 200) // nothing to follow yet
	post(strings.Replace(add, "127.0.0.1", "203.0.113.9", 1), 400)
	post(strings.Replace(add, "opnsense_dnsmasq", "adguard", 1), 400)
	post(strings.Replace(add, `"s1"`, `""`, 1), 400)
	if l := list(); len(l) != 0 {
		t.Fatalf("refused requests left %v", l)
	}
	post(add, 200)
	post(add, 200)
	l := list()
	if len(l) != 1 || l[0].Enabled || l[0].IPv4 != "192.168.1.1" || l[0].Config["skip_tls_verify"] != "yes" || l[0].Config["secret"] != "s1" {
		t.Fatalf("added: %+v", l)
	}
	l[0].Enabled, l[0].IPv4 = true, "192.168.1.9" // an admin's own choice
	if _, err := h.db.SaveLocalDNSServer(l[0]); err != nil {
		t.Fatal(err)
	}
	post(`{"provider":"opnsense_unbound","key":"k2","secret":"s2","url":"https://127.0.0.1:7443","ipv4":"192.168.1.1"}`, 200)
	post(`{"url":"http://127.0.0.1:8080","ipv4":"192.168.2.1"}`, 200)
	l = list()
	if len(l) != 2 || !l[0].Enabled || l[1].Enabled || l[0].IPv4 != "192.168.1.9" || l[1].IPv4 != "192.168.2.1" {
		t.Fatalf("after the second: %+v", l)
	}
	for _, s := range l {
		if s.Config["key"] != "k2" || s.Config["secret"] != "s2" || s.URL != "http://127.0.0.1:8080" {
			t.Errorf("%s: %s %v", s.Provider, s.URL, s.Config)
		}
	}
	rec := doJSON(mux, "GET", url, "", nil, key)
	if s := rec.Body.String(); rec.Code != 200 || strings.Count(s, `"present":true`) != 2 || strings.Contains(s, "s2") || !strings.Contains(s, `"key":"k2"`) {
		t.Errorf("status: %d %s", rec.Code, s)
	}
	// A deleted one stays away until it is added again.
	if err := h.db.DeleteLocalDNSServer(l[1].ID); err != nil {
		t.Fatal(err)
	}
	post(`{"url":"https://127.0.0.1:7443"}`, 200)
	if l := list(); len(l) != 1 {
		t.Errorf("came back: %v", l)
	}
}
