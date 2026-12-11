package handlers

import (
	"testing"
	"time"
)

func TestGeoIPUpdateDue(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	dbip := "/data/geoip/dbip-country-lite.mmdb"
	cases := []struct {
		name    string
		days    int
		path    string
		age     time.Duration
		lastTry time.Time
		want    string
	}{
		{"never", 0, dbip, 90 * day, time.Time{}, ""},
		{"fresh", 7, dbip, 6 * day, time.Time{}, ""},
		{"due", 7, dbip, 8 * day, time.Time{}, "dbip"},
		{"maxmind due", 1, "/data/geoip/GeoLite2-Country.mmdb", 25 * time.Hour, time.Time{}, "maxmind"},
		{"own file never refreshed", 1, "/srv/countries.mmdb", 90 * day, time.Time{}, ""},
		{"failed recently", 7, dbip, 8 * day, now.Add(-time.Hour), ""},
		{"retry after 6h", 7, dbip, 8 * day, now.Add(-7 * time.Hour), "dbip"},
	}
	for _, c := range cases {
		if got := geoipUpdateDue(c.days, c.path, now.Add(-c.age), c.lastTry, now); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
