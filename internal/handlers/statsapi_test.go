package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

func TestStatsAPI(t *testing.T) {
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sup := caddy.NewSupervisor("caddy", "http://127.0.0.1:1", tmp, db)
	gen := caddyfile.New(db, tmp, "http://127.0.0.1:1")
	h := New(db, auth.New(db, "", ""), sup, caddy.NewMetricsCollector("http://127.0.0.1:1"), gen,
		plugins.New(db, "go", "xcaddy", "caddy", tmp), audit.New(db))
	h.SetStatsAPIPath("/api/v1/stats")

	mk := func(name, host string, api models.HostStatsAPI) int64 {
		id, err := db.CreateHost(&models.Host{Name: name, Hostnames: host, Type: "reverse_proxy", Enabled: true, Port443: true,
			DestScheme: "http", DestHost: "127.0.0.1", DestPort: "80", TLSMode: "global", StatsAPI: api})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mk("Alpha", "a.example.com", models.HostStatsAPI{})
	bID := mk("Beta", "b.example.com", models.HostStatsAPI{Mode: "custom", Types: []string{"traffic"}})
	mk("Hidden", "c.example.com", models.HostStatsAPI{Mode: "off"})
	if got, _ := db.GetHost(bID); got.StatsAPI.Mode != "custom" || len(got.StatsAPI.Types) != 1 {
		t.Fatalf("host stats_api not stored: %+v", got.StatsAPI)
	}

	call := func(url string, hdr map[string]string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodGet, url, nil)
		req.RemoteAddr = "192.0.2.10:5555"
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeStatsAPI(rec, req)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}

	// Off: not found, even with a token.
	if code, _ := call("/api/v1/stats?token=x", nil); code != http.StatusNotFound {
		t.Fatalf("disabled API answered %d", code)
	}
	s := models.DefaultStatsAPISettings()
	s.Enabled = true
	s.Token = "cmddy_testtoken"
	if err := db.SaveStatsAPISettings(s); err != nil {
		t.Fatal(err)
	}
	if code, _ := call("/api/v1/stats?token=wrong", nil); code != http.StatusUnauthorized {
		t.Fatalf("wrong token answered %d", code)
	}
	code, m := call("/api/v1/stats?token=cmddy_testtoken", nil)
	if code != http.StatusOK {
		t.Fatalf("all: %d %v", code, m)
	}
	hosts, _ := m["hosts"].([]any)
	if len(hosts) != 2 {
		t.Fatalf("want 2 hosts (Hidden is off), got %d", len(hosts))
	}
	for _, x := range hosts {
		e := x.(map[string]any)
		if e["name"] == "Beta" {
			if _, ok := e["health"]; ok {
				t.Errorf("Beta shares only traffic, got health")
			}
			if _, ok := e["traffic"]; !ok {
				t.Errorf("Beta traffic missing")
			}
		}
	}
	if _, ok := m["global"].(map[string]any)["caddy"]; !ok {
		t.Errorf("global caddy missing")
	}

	code, m = call("/api/v1/stats?scope=global&types=caddy", map[string]string{"Authorization": "Bearer cmddy_testtoken"})
	if code != http.StatusOK || m["hosts"] != nil {
		t.Fatalf("global scope: %d %v", code, m)
	}
	if g := m["global"].(map[string]any); len(g) != 1 || g["caddy"] == nil {
		t.Errorf("types filter: %v", g)
	}

	code, m = call("/api/v1/stats?token=cmddy_testtoken&host=a.example.com", nil)
	if code != http.StatusOK || m["global"] != nil || len(m["hosts"].([]any)) != 1 {
		t.Fatalf("one host: %d %v", code, m)
	}
	if code, _ = call("/api/v1/stats?token=cmddy_testtoken&host=c.example.com", nil); code == http.StatusOK {
		t.Errorf("host with stats off answered 200")
	}
	if code, _ = call("/api/v1/stats?token=cmddy_testtoken&types=nope", nil); code != http.StatusBadRequest {
		t.Errorf("bad type answered %d", code)
	}

	// Disabled global group is never returned.
	s.Types["caddy"] = false
	_ = db.SaveStatsAPISettings(s)
	_, m = call("/api/v1/stats?token=cmddy_testtoken&scope=global", nil)
	if _, ok := m["global"].(map[string]any)["caddy"]; ok {
		t.Errorf("disabled group returned")
	}

	// IP allow list.
	s.AllowedIPs = "10.0.0.0/8"
	_ = db.SaveStatsAPISettings(s)
	if code, _ = call("/api/v1/stats?token=cmddy_testtoken", nil); code != http.StatusForbidden {
		t.Errorf("address outside allow list answered %d", code)
	}
}
