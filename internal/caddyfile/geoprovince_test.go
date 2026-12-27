package caddyfile

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

const cityDB = "../geoip/testdata/GeoLite2-City-Test.mmdb"

// Provinces are checked together with their own country, since codes repeat (CA-ON, US-CA).
func TestGeoIPProvinceRules(t *testing.T) {
	for _, c := range []struct {
		mode, list string
		want       []string
	}{
		{"whitelist", "US,CA-ON,CA-QC", []string{
			"\tallow_countries US\n",
			"\tallow_countries CA\n\t\t\tallow_subdivisions ON QC\n"}},
		{"blacklist", "RU,US-CA", []string{
			"\tdeny_countries RU US\n",
			"\tallow_countries US\n\t\t\tdeny_subdivisions CA\n"}},
		{"whitelist", "GB-ENG", []string{"\tallow_countries GB\n\t\t\tallow_subdivisions ENG\n"}},
	} {
		gen, _ := accessMatrixDB(t, models.GlobalSettings{GeoIPMode: c.mode, GeoIPCountries: c.list})
		out, err := gen.Render()
		if err != nil {
			t.Fatal(err)
		}
		// Compare without depending on how deep the block is indented.
		k := strings.Index(out, "@cmddy_geoblock {\n")
		if k < 0 {
			t.Fatalf("%s %s: no inline filter:\n%s", c.mode, c.list, out)
		}
		indent := out[strings.LastIndex(out[:k], "\n")+1 : k]
		block := strings.ReplaceAll("\n"+out[k:k+strings.Index(out[k:], "log_append")], "\n"+indent, "\n\t")
		for _, w := range c.want {
			if !strings.Contains(block, w) {
				t.Errorf("%s %s lacks %q:\n%s", c.mode, c.list, w, block)
			}
		}
		if n := strings.Count(block, "not maxmind_geolocation {"); n != len(c.want) {
			t.Errorf("%s %s: %d lookups, want %d:\n%s", c.mode, c.list, n, len(c.want), block)
		}
		if !strings.Contains(block, "not remote_ip private_ranges") || !strings.Contains(out, `respond @cmddy_geoblock "Forbidden" 403`) {
			t.Errorf("%s %s: LAN pass or refusal missing", c.mode, c.list)
		}
	}
	// A whole country covers its provinces and keeps the one-line import.
	gen, _ := accessMatrixDB(t, models.GlobalSettings{GeoIPMode: "whitelist", GeoIPCountries: "CA-ON,CA"})
	if out, err := gen.Render(); err != nil || !strings.Contains(out, "allow_countries CA\n") || strings.Contains(out, "subdivisions") {
		t.Errorf("whole country: %v\n%s", err, out)
	}
}

func TestGeoIPProvinceRulesCaddyValidate(t *testing.T) {
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	db, err := filepath.Abs(cityDB)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"whitelist", "blacklist"} {
		gen, _ := accessMatrixDB(t, models.GlobalSettings{GeoIPMode: mode, GeoIPCountries: "US,CA-ON,GB-ENG", GeoIPDBPath: db})
		if res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput(); err != nil {
			t.Fatalf("%s: caddy rejects it: %v\n%s", mode, err, res)
		}
	}
}
