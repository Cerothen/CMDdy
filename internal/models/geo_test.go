package models

import (
	"fmt"
	"testing"
)

func TestGeoPlaces(t *testing.T) {
	for csv, want := range map[string]string{
		"":                  "[]",
		"us, ca-on,CA-QC":   "[{US []} {CA [ON QC]}]",
		"CA-ON,CA,CA-QC,FR": "[{CA []} {FR []}]", // the whole country wins
		"CA-ON,CA-ON":       "[{CA [ON]}]",
	} {
		if got := fmt.Sprint(GeoPlaces(csv)); got != want {
			t.Errorf("GeoPlaces(%q) = %s, want %s", csv, got, want)
		}
	}
	for _, c := range []struct {
		country, province string
		want              bool
	}{{"US", "", true}, {"US", "CA", true}, {"CA", "ON", true}, {"CA", "BC", false}, {"CA", "", false}, {"DE", "", false}} {
		if got := GeoListed("US,CA-ON", c.country, c.province); got != c.want {
			t.Errorf("GeoListed(%s, %s) = %v", c.country, c.province, got)
		}
	}
	if GeoHasProvinces("US,CA") || !GeoHasProvinces("US,CA-ON") {
		t.Error("GeoHasProvinces is wrong")
	}
	if err := CheckGeoPlaces("US,CA-ON,FR-20R,GB-ENG"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"USA", "ca", "CA-", "CA-ONTA", "CA ON", "CA-ON}"} {
		if CheckGeoPlaces(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
