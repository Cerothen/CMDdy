package geoip

import (
	"net"
	"sort"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

// Province is a first-level subdivision (province, state, region...) of a country.
type Province struct {
	Code string `json:"code"` // the region part of ISO 3166-2, e.g. "ON"
	Name string `json:"name"`
}

type subdivision struct {
	ISOCode string            `maxminddb:"iso_code"`
	Names   map[string]string `maxminddb:"names"`
}

// Lookup returns an IP's ISO country code and its first-level province code ("" when unknown).
func Lookup(r *maxminddb.Reader, ip net.IP) (country, province string, err error) {
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		Subdivisions []struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"subdivisions"`
	}
	if err = r.Lookup(ip, &rec); err != nil {
		return "", "", err
	}
	// The largest subdivision comes first (England before West Berkshire).
	if len(rec.Subdivisions) > 0 {
		province = strings.ToUpper(rec.Subdivisions[0].ISOCode)
	}
	return strings.ToUpper(rec.Country.ISOCode), province, nil
}

// IsCity reports whether a database file has city-level records, going by its own metadata.
func IsCity(path string) bool {
	r, err := maxminddb.Open(path)
	if err != nil {
		return false
	}
	defer r.Close()
	return strings.Contains(r.Metadata.DatabaseType, "City")
}

// Provinces lists every province a database knows, by country code. It reads the whole
// database, which takes seconds on a full City file. The map is empty when the database
// has no province codes.
func Provinces(path string) (map[string][]Province, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	names := map[string]map[string]string{}
	// Networks share their subdivision records, so each one is only decoded once.
	seen := map[uintptr]bool{}
	nets := r.Networks(maxminddb.SkipAliasedNetworks)
	for nets.Next() {
		var rec struct {
			Country struct {
				ISOCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
			Subdivisions []uintptr `maxminddb:"subdivisions"`
		}
		if _, err := nets.Network(&rec); err != nil {
			return nil, err
		}
		if rec.Country.ISOCode == "" || len(rec.Subdivisions) == 0 || seen[rec.Subdivisions[0]] {
			continue
		}
		seen[rec.Subdivisions[0]] = true
		var s subdivision
		if err := r.Decode(rec.Subdivisions[0], &s); err != nil {
			return nil, err
		}
		if s.ISOCode == "" {
			continue
		}
		cc, code := strings.ToUpper(rec.Country.ISOCode), strings.ToUpper(s.ISOCode)
		if names[cc] == nil {
			names[cc] = map[string]string{}
		}
		if names[cc][code] == "" {
			names[cc][code] = s.Names["en"]
		}
	}
	if err := nets.Err(); err != nil {
		return nil, err
	}
	out := make(map[string][]Province, len(names))
	for cc, m := range names {
		for code, name := range m {
			if name == "" {
				name = code
			}
			out[cc] = append(out[cc], Province{Code: code, Name: name})
		}
		sort.Slice(out[cc], func(i, j int) bool { return out[cc][i].Name < out[cc][j].Name })
	}
	return out, nil
}
