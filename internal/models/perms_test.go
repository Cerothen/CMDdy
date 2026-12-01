package models

import (
	"reflect"
	"testing"
	"time"
)

func TestLevels(t *testing.T) {
	if MaxLevel("view", "edit") != "edit" || MaxLevel("edit", "none") != "edit" || MaxLevel("bogus", "view") != "view" {
		t.Error("MaxLevel")
	}
	if !LevelAtLeast("edit", "view") || LevelAtLeast("view", "edit") || LevelAtLeast("", "view") || LevelAtLeast("admin", "view") {
		t.Error("LevelAtLeast: unknown levels must grant nothing")
	}
	for _, f := range Features {
		if RoleDefault("admin", f) != "edit" || RoleDefault("editor", f) != "edit" {
			t.Errorf("admin/editor %s", f)
		}
		want := "view"
		if f == "hosts" || f == "caddy" {
			want = "edit"
		}
		if got := RoleDefault("viewer", f); got != want {
			t.Errorf("viewer %s = %s", f, got)
		}
	}
}

// Security: unknown features, levels, flags and sections are dropped, not passed through.
func TestNormalizePerms(t *testing.T) {
	got := NormalizeFeatures(map[string]string{"hosts": " EDIT ", "audit": "view", "bogus": "edit", "logs": "admin", "tls": "none"})
	if !reflect.DeepEqual(got, map[string]string{"hosts": "edit", "audit": "view", "tls": "none"}) {
		t.Errorf("NormalizeFeatures = %v", got)
	}
	if got := NormalizeFlags([]string{FlagUnban, "root", FlagUnban, FlagBasicAuthInline}); !reflect.DeepEqual(got, []string{FlagUnban, FlagBasicAuthInline}) {
		t.Errorf("NormalizeFlags = %v", got)
	}
	if got := NormalizeSections([]string{" Routes ", "secrets", "tls"}); !reflect.DeepEqual(got, []string{"routes", "tls"}) {
		t.Errorf("NormalizeSections = %v", got)
	}
	if got := NormalizeSections(HostSections); len(got) != 0 {
		t.Errorf("all sections should mean no limit, got %v", got)
	}
}

func TestTokenAllows(t *testing.T) {
	var nilSess *Session
	if nilSess.Token() || !nilSess.TokenAllows("hosts", "edit") {
		t.Error("nil session")
	}
	s := &Session{TokenID: 1, TokenScopes: map[string]string{"hosts": "view"}}
	if !s.TokenAllows("hosts", "view") || s.TokenAllows("hosts", "edit") || s.TokenAllows("settings", "view") || !s.TokenAllows("", "edit") {
		t.Error("token scopes")
	}
	if !(&Session{}).TokenAllows("settings", "edit") {
		t.Error("cookie sessions are not limited by scopes")
	}
}

func TestSplitHelpers(t *testing.T) {
	if got := SplitList(" a, b\r\n\nc ,,"); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("SplitList = %v", got)
	}
	if got := SplitTags("Prod\nprod, media"); !reflect.DeepEqual(got, []string{"Prod", "media"}) {
		t.Errorf("SplitTags = %v", got)
	}
	if JoinLines([]string{"a", "b"}) != "a\nb" {
		t.Error("JoinLines")
	}
	got := ParsePortSpecs("8080, https:8443\n:9000 udp:53 HTTP:81")
	want := []PortSpec{{Port: "8080"}, {Scheme: "https", Port: "8443"}, {Port: "9000"}, {Scheme: "udp", Port: "53"}, {Scheme: "http", Port: "81"}}
	if len(got) != len(want) {
		t.Fatalf("ParsePortSpecs = %+v", got)
	}
	for i := range want {
		if got[i].Port != want[i].Port || (want[i].Scheme != "" && got[i].Scheme != want[i].Scheme) {
			t.Errorf("ParsePortSpecs[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestEffectiveGeoIP(t *testing.T) {
	gs := &GlobalSettings{GeoIPMode: "Deny", GeoIPCountries: "CN"}
	cases := []struct{ mode, countries, wantMode, wantC string }{
		{"", "", "blacklist", "CN"},
		{"inherit", "US", "blacklist", "CN"},
		{"allow", "US", "whitelist", "US"},
		{"none", "US", "", ""},
	}
	for _, c := range cases {
		m, cs := EffectiveGeoIP(c.mode, c.countries, gs)
		if m != c.wantMode || (m != "" && cs != c.wantC) {
			t.Errorf("EffectiveGeoIP(%q) = %q %q", c.mode, m, cs)
		}
	}
	if m, _ := EffectiveGeoIP("", "", nil); m != "" {
		t.Error("nil global settings")
	}
}

func TestMaintenanceWindow(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.Local)
	cases := []struct {
		name string
		m    HostMaintenance
		want bool
	}{
		{"off", HostMaintenance{Enabled: false, On: true}, false},
		{"on now", HostMaintenance{Enabled: true, On: true}, true},
		{"on but ended", HostMaintenance{Enabled: true, On: true, End: "2026-06-01T11:00"}, false},
		{"scheduled started", HostMaintenance{Enabled: true, Start: "2026-06-01T11:00", End: "2026-06-01T13:00"}, true},
		{"scheduled later", HostMaintenance{Enabled: true, Start: "2026-06-01T13:00"}, false},
		{"rfc3339", HostMaintenance{Enabled: true, Start: now.Add(-time.Minute).Format(time.RFC3339)}, true},
		{"bad time", HostMaintenance{Enabled: true, Start: "soon"}, false},
		{"no schedule", HostMaintenance{Enabled: true}, false},
	}
	for _, c := range cases {
		if got := c.m.ActiveAt(now); got != c.want {
			t.Errorf("%s: ActiveAt = %v", c.name, got)
		}
	}
	if MaintenanceFile(7) == "" || MaintenanceDir("/d") == "" {
		t.Error("paths")
	}
}
