package models

import (
	"encoding/json"
	"testing"
)

func TestRouteEffectiveAccess(t *testing.T) {
	h := &Host{LANOnly: true, GeoIPMode: "blacklist", GeoIPCountries: "RU", Fail2BanEnabled: true}
	own := RouteAccess{IPMatchType: "remote_ip", IPMatchValues: "10.0.0.0/8", GeoIPMode: "whitelist", GeoIPCountries: "CA", CrowdSecEnabled: true}
	for _, c := range []struct {
		name           string
		access, threat bool
		lan, f2b, cs   bool
		geo            string
	}{
		{"inherit both", false, false, true, true, false, "blacklist"},
		{"own access only", true, false, false, true, false, "blacklist"},
		{"own threats only", false, true, true, false, true, "whitelist"},
		{"own both", true, true, false, false, true, "whitelist"},
	} {
		r := Route{AccessOverride: c.access, ThreatOverride: c.threat, Access: own, Type: "reverse_proxy"}
		a := r.EffectiveAccess(h)
		if a.LANOnly != c.lan || a.Fail2BanEnabled != c.f2b || a.CrowdSecEnabled != c.cs || a.GeoIPMode != c.geo {
			t.Errorf("%s: got lan %v f2b %v cs %v geo %q", c.name, a.LANOnly, a.Fail2BanEnabled, a.CrowdSecEnabled, a.GeoIPMode)
		}
		if r.Overrides() != (c.access || c.threat) || r.OwnAccess() != c.access {
			t.Errorf("%s: Overrides %v OwnAccess %v", c.name, r.Overrides(), r.OwnAccess())
		}
	}
}

func TestRouteJSONThreatOverride(t *testing.T) {
	for _, c := range []struct {
		in             string
		start          Route
		access, threat bool
	}{
		{`{"access_override":true}`, Route{}, true, true},
		{`{"access_override":false}`, Route{ThreatOverride: true}, false, false},
		{`{"access_override":true,"threat_override":false}`, Route{}, true, false},
		{`{"threat_override":true}`, Route{}, false, true},
		{`{"notes":"x"}`, Route{AccessOverride: true, ThreatOverride: false}, true, false},
	} {
		r := c.start
		if err := json.Unmarshal([]byte(c.in), &r); err != nil {
			t.Fatal(err)
		}
		if r.AccessOverride != c.access || r.ThreatOverride != c.threat {
			t.Errorf("%s: access %v threat %v, want %v %v", c.in, r.AccessOverride, r.ThreatOverride, c.access, c.threat)
		}
	}
}
