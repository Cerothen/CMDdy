package models

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// GeoPlace is one country of a GeoIP filter: all of it, or only some of its provinces.
type GeoPlace struct {
	Country   string
	Provinces []string // codes without the country ("ON"); none = the whole country
}

// GeoPlaces reads a filter's list of countries ("US") and provinces ("CA-ON"), in the order
// they were listed. A country listed as a whole includes its provinces.
func GeoPlaces(csv string) []GeoPlace {
	var out []GeoPlace
	at, whole := map[string]int{}, map[string]bool{}
	for _, v := range SplitList(strings.ToUpper(csv)) {
		cc, prov, _ := strings.Cut(v, "-")
		i, ok := at[cc]
		if !ok {
			i = len(out)
			at[cc] = i
			out = append(out, GeoPlace{Country: cc})
		}
		switch {
		case prov == "":
			whole[cc], out[i].Provinces = true, nil
		case !whole[cc] && !slices.Contains(out[i].Provinces, prov):
			out[i].Provinces = append(out[i].Provinces, prov)
		}
	}
	return out
}

// GeoListed reports whether a filter's list holds a country and province.
func GeoListed(csv, country, province string) bool {
	for _, p := range GeoPlaces(csv) {
		if p.Country == country {
			return len(p.Provinces) == 0 || slices.Contains(p.Provinces, province)
		}
	}
	return false
}

// GeoHasProvinces reports whether a filter lists provinces, which only a City database knows.
func GeoHasProvinces(csv string) bool {
	return slices.ContainsFunc(GeoPlaces(csv), func(p GeoPlace) bool { return len(p.Provinces) > 0 })
}

var geoPlaceRe = regexp.MustCompile(`^[A-Z]{2}(-[A-Z0-9]{1,3})?$`)

// CheckGeoPlaces validates a comma-separated list of country and province codes.
func CheckGeoPlaces(csv string) error {
	for _, c := range SplitList(csv) {
		if !geoPlaceRe.MatchString(c) {
			return fmt.Errorf("invalid country or province code %q (use ISO codes such as US, DE or CA-ON)", c)
		}
	}
	return nil
}
