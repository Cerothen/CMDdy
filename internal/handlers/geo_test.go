package handlers

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/geoip"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/reqlog"
)

// useCityDB installs MaxMind's test City database as the downloaded one.
func useCityDB(t *testing.T, h *Handler) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "geoip", "testdata", "GeoLite2-City-Test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(h.dataDir, "geoip", geoip.FileName(geoip.SourceMaxMind, geoip.EditionCity))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // Windows can't remove an open file
		h.geo.mu.Lock()
		defer h.geo.mu.Unlock()
		if h.geo.r != nil {
			_ = h.geo.r.Close()
		}
	})
}

func TestGeoIPProvincesAndFill(t *testing.T) {
	h, mux := routeTestServer(t)
	if err := h.SetRequestsDB(filepath.Join(t.TempDir(), "requests.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.reqlog.Close() })
	ck := login(t, mux, "superadmin", "secret123")
	if code, b := call20(t, mux, ck, http.MethodPost, "/api/requests/provinces", ""); code != http.StatusConflict {
		t.Fatalf("fill without a City database: %d %s", code, b)
	}
	h.reqlog.HandleLogLine(`{"ts":` + strconv.FormatInt(time.Now().Unix(), 10) + `,"logger":"http.log.access.log0","request":{"client_ip":"216.160.83.56","method":"GET","host":"a.example.com","uri":"/"},"status":502}`)

	useCityDB(t, h)
	viewer := login(t, mux, "viewer1", "pw1")
	var got struct {
		Edition   string                      `json:"edition"`
		Ready     bool                        `json:"ready"`
		Provinces map[string][]geoip.Province `json:"provinces"`
	}
	for end := time.Now().Add(20 * time.Second); !got.Ready; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the provinces were never read")
		}
		_, b := call20(t, mux, viewer, http.MethodGet, "/api/geoip/provinces", "")
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
	}
	if got.Edition != "city" || len(got.Provinces["US"]) != 2 {
		t.Errorf("provinces %+v", got)
	}
	if code, b := call20(t, mux, ck, http.MethodPost, "/api/requests/provinces", ""); code != http.StatusOK {
		t.Fatalf("fill: %d %s", code, b)
	}
	for end := time.Now().Add(20 * time.Second); h.reqlog.Backfill().Running; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still running")
		}
	}
	if _, n, err := h.reqlog.Search(reqlog.Filter{Country: "US-WA"}); err != nil || n != 1 {
		t.Errorf("%d rows in US-WA (%v), want 1: %+v", n, err, h.reqlog.Backfill())
	}
}

// A province filter can't be applied with a database that only knows countries.
func TestProvinceFilterNeedsCityDB(t *testing.T) {
	h, _ := routeTestServer(t)
	if _, err := h.db.CreateHost(&models.Host{Name: "Shop", Hostnames: "shop.example.com", Type: "reverse_proxy", Enabled: true,
		DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000", GeoIPMode: "whitelist", GeoIPCountries: "US,CA-ON"}); err != nil {
		t.Fatal(err)
	}
	country := filepath.Join(h.dataDir, "geoip", geoip.FileName(geoip.SourceDBIP, geoip.EditionCountry))
	if err := os.MkdirAll(filepath.Dir(country), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(country, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.geoIPProblem(); err == nil || !strings.Contains(err.Error(), "City database") || !strings.Contains(err.Error(), "Shop") {
		t.Errorf("problem = %v", err)
	}
	if err := os.Remove(country); err != nil {
		t.Fatal(err)
	}
	useCityDB(t, h)
	if err := h.geoIPProblem(); err != nil {
		t.Errorf("with a City database: %v", err)
	}
}
