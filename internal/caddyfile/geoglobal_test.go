package caddyfile

import (
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// A global country filter applies to every host that inherits it; a host set to
// "none" drops it and a host with its own list uses that instead.
func TestGlobalGeoIPInheritance(t *testing.T) {
	t.Parallel()
	db, gen, _ := buildScenario(t)
	gs, err := db.GetGlobalSettings()
	if err != nil {
		t.Fatal(err)
	}
	gs.GeoIPMode, gs.GeoIPCountries = "blacklist", "RU,CN"
	if err := db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	hosts, _ := db.ListHosts()
	var http []models.Host
	for _, h := range hosts {
		if h.Type != "l4" {
			http = append(http, h)
		}
	}
	if len(http) < 2 {
		t.Skip("scenario needs two HTTP hosts")
	}
	http[0].GeoIPMode, http[0].GeoIPCountries = "none", ""
	http[1].GeoIPMode, http[1].GeoIPCountries = "whitelist", "DE"
	for i := range http[:2] {
		if err := db.UpdateHost(&http[i]); err != nil {
			t.Fatal(err)
		}
	}
	gen.SetFeatures(func() (Features, bool) { return Features{GeoIP: true, L4: true}, true })
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "allow_countries DE") {
		t.Error("host override (allow DE) missing")
	}
	if len(http) > 2 && !strings.Contains(out, "deny_countries RU CN") {
		t.Error("inherited global block-list missing")
	}
}

func TestEffectiveGeoIP(t *testing.T) {
	t.Parallel()
	gs := &models.GlobalSettings{GeoIPMode: "blacklist", GeoIPCountries: "RU"}
	for _, c := range []struct{ mode, countries, wantMode, wantC string }{
		{"", "", "blacklist", "RU"},
		{"inherit", "US", "blacklist", "RU"},
		{"none", "US", "", ""},
		{"allow", "US", "whitelist", "US"},
		{"deny", "US", "blacklist", "US"},
		{"whitelist", "", "", ""},
	} {
		m, cs := models.EffectiveGeoIP(c.mode, c.countries, gs)
		if m != c.wantMode || cs != c.wantC {
			t.Errorf("%q/%q = %q/%q, want %q/%q", c.mode, c.countries, m, cs, c.wantMode, c.wantC)
		}
	}
	if m, _ := models.EffectiveGeoIP("", "", nil); m != "" {
		t.Error("nil globals must mean no filter")
	}
}
