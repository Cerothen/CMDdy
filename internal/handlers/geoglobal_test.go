package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// The global GeoIP filter is saved with the settings, normalised and validated.
func TestSaveGlobalGeoIPFilter(t *testing.T) {
	mux, c := round20Server(t)
	_, b := call20(t, mux, c, "GET", "/api/settings", "")
	var gs map[string]any
	if err := json.Unmarshal(b, &gs); err != nil {
		t.Fatal(err)
	}
	gs["geoip_mode"], gs["geoip_countries"] = "deny", "ru, cn"
	body, _ := json.Marshal(gs)
	if code, rb := call20(t, mux, c, "PUT", "/api/settings", string(body)); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, rb)
	}
	_, b = call20(t, mux, c, "GET", "/api/settings", "")
	if !strings.Contains(string(b), `"geoip_mode":"blacklist"`) || !strings.Contains(string(b), `"geoip_countries":"RU,CN"`) {
		t.Errorf("settings: %s", b)
	}
	gs["geoip_mode"], gs["geoip_countries"] = "whitelist", "us, ca-on"
	body, _ = json.Marshal(gs)
	if code, rb := call20(t, mux, c, "PUT", "/api/settings", string(body)); code != http.StatusOK {
		t.Errorf("province refused: %d %s", code, rb)
	}
	gs["geoip_mode"], gs["geoip_countries"] = "sometimes", "RU"
	body, _ = json.Marshal(gs)
	if code, _ := call20(t, mux, c, "PUT", "/api/settings", string(body)); code != http.StatusBadRequest {
		t.Errorf("bad mode accepted: %d", code)
	}
	gs["geoip_mode"], gs["geoip_countries"] = "whitelist", "USA"
	body, _ = json.Marshal(gs)
	if code, _ := call20(t, mux, c, "PUT", "/api/settings", string(body)); code != http.StatusBadRequest {
		t.Errorf("bad country accepted: %d", code)
	}
}
