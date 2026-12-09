package ondemand

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestGateApprovesOnDemandHostsWithRateLimit(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, h := range []models.Host{
		{Name: "wild", Hostnames: "*.apps.example.com", TLSOnDemand: "on"},
		{Name: "plain", Hostnames: "plain.example.com"},
		{Name: "off", Hostnames: "off.example.com", TLSOnDemand: "off"},
	} {
		h.Type, h.Enabled, h.Port443, h.DestScheme, h.DestHost, h.DestPort, h.TLSMode = "reverse_proxy", true, true, "http", "127.0.0.1", "80", "global"
		if _, err := db.CreateHost(&h); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SaveTLSConfig(&models.TLSConfig{CertAuthority: "production", OnDemand: true, OnDemandInterval: 60, OnDemandBurst: 2}); err != nil {
		t.Fatal(err)
	}
	g := New(db)
	now := time.Unix(1_000_000, 0)
	g.now = func() time.Time { return now }

	for _, c := range []struct {
		domain string
		want   int
	}{
		{"a.apps.example.com", http.StatusOK},
		{"A.Apps.Example.com.", http.StatusOK}, // known name: not counted again
		{"x.y.apps.example.com", http.StatusForbidden},
		{"off.example.com", http.StatusForbidden},
		{"other.example.org", http.StatusForbidden},
		{"plain.example.com", http.StatusOK}, // inherits the global setting
		{"b.apps.example.com", http.StatusTooManyRequests},
		{"", http.StatusBadRequest},
	} {
		if got := g.Check(c.domain); got != c.want {
			t.Errorf("Check(%q) = %d, want %d", c.domain, got, c.want)
		}
	}
	now = now.Add(61 * time.Second)
	if got := g.Check("b.apps.example.com"); got != http.StatusOK {
		t.Errorf("after the interval: %d, want 200", got)
	}
}
