package geoip

import (
	"net"
	"path/filepath"
	"testing"

	"github.com/oschwald/maxminddb-golang"
)

// testCity is MaxMind's own small test database (github.com/maxmind/MaxMind-DB, Apache-2.0 or MIT).
var testCity = filepath.Join("testdata", "GeoLite2-City-Test.mmdb")

func TestLookupProvince(t *testing.T) {
	r, err := maxminddb.Open(testCity)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for ip, want := range map[string][2]string{
		"216.160.83.56":  {"US", "WA"},
		"2.125.160.216":  {"GB", "ENG"}, // England before West Berkshire
		"67.43.156.1":    {"BT", ""},    // no province in the record
		"203.0.113.7":    {"", ""},      // not in the database
		"175.16.199.100": {"CN", "22"},
	} {
		cc, prov, err := Lookup(r, net.ParseIP(ip))
		if err != nil || cc != want[0] || prov != want[1] {
			t.Errorf("Lookup(%s) = %q, %q, %v, want %q", ip, cc, prov, err, want)
		}
	}
}

func TestProvinces(t *testing.T) {
	if !IsCity(testCity) || IsCity(filepath.Join("testdata", "missing.mmdb")) {
		t.Error("IsCity is wrong")
	}
	list, err := Provinces(testCity)
	if err != nil {
		t.Fatal(err)
	}
	if us := list["US"]; len(us) != 2 || us[0] != (Province{"CA", "California"}) || us[1] != (Province{"WA", "Washington"}) {
		t.Errorf("US = %v", us)
	}
	if gb := list["GB"]; len(gb) != 1 || gb[0].Code != "ENG" {
		t.Errorf("GB = %v, want England only", gb)
	}
	if _, ok := list["BT"]; ok {
		t.Error("a country without provinces is listed")
	}
}
