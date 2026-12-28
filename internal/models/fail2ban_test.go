package models

import (
	"encoding/json"
	"testing"
)

func TestResolveFail2Ban(t *testing.T) {
	for _, c := range []struct {
		mode, typ string
		all, want bool
	}{
		{"", "reverse_proxy", false, false},
		{"", "reverse_proxy", true, true},
		{"on", "reverse_proxy", false, true},
		{"off", "reverse_proxy", true, false},
		{"monitor", "reverse_proxy", true, false},
		{"on", "l4", true, false},
		{"", "l4", true, false},
	} {
		h := Host{Type: c.typ, Fail2BanMode: c.mode}
		h.ResolveFail2Ban(c.all)
		if h.Fail2BanEnabled != c.want {
			t.Errorf("mode %q type %s all %v: got %v", c.mode, c.typ, c.all, h.Fail2BanEnabled)
		}
	}
}

func TestHostJSONFail2BanMode(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"fail2ban_enabled": true}`, "on"}, // written before fail2ban_mode existed
		{`{"fail2ban_enabled": false}`, ""},  // inherits
		{`{}`, ""},                           // inherits
		{`{"fail2ban_mode": "off", "fail2ban_enabled": true}`, "off"},
		{`{"fail2ban_mode": "", "fail2ban_enabled": true}`, ""}, // effective value from an inherited "on"
	} {
		var h Host
		if err := json.Unmarshal([]byte(c.in), &h); err != nil {
			t.Fatal(err)
		}
		if h.Fail2BanMode != c.want {
			t.Errorf("%s: mode %q, want %q", c.in, h.Fail2BanMode, c.want)
		}
	}
	// Decoded onto a stored host (partial updates): omitted fields keep the mode.
	for _, c := range []struct{ stored, in, want string }{
		{"off", `{"name": "x"}`, "off"},
		{"on", `{"name": "x"}`, "on"},
		{"on", `{"fail2ban_enabled": false}`, ""},
		{"off", `{"fail2ban_enabled": false}`, "off"},
		{"", `{"fail2ban_enabled": true}`, "on"},
	} {
		h := Host{Fail2BanMode: c.stored}
		if err := json.Unmarshal([]byte(c.in), &h); err != nil {
			t.Fatal(err)
		}
		if h.Fail2BanMode != c.want {
			t.Errorf("stored %q + %s: mode %q, want %q", c.stored, c.in, h.Fail2BanMode, c.want)
		}
	}
	var h Host
	if err := json.Unmarshal([]byte(`{"name": "App", "hostnames": "a.example.com", "fail2ban_file": "x"}`), &h); err != nil ||
		h.Name != "App" || h.Hostnames != "a.example.com" || h.Fail2BanFile != "x" {
		t.Errorf("other fields not decoded: %+v %v", h, err)
	}
}

func TestHostJSONCrowdSecMode(t *testing.T) {
	for _, c := range []struct{ stored, in, want string }{
		{"", `{"crowdsec_enabled": true}`, "on"},
		{"", `{"crowdsec_enabled": false}`, ""},
		{"off", `{"name": "x"}`, "off"},
		{"on", `{"crowdsec_enabled": false}`, ""},
		{"", `{"crowdsec_mode": "off", "crowdsec_enabled": true}`, "off"},
	} {
		h := Host{CrowdSecMode: c.stored}
		if err := json.Unmarshal([]byte(c.in), &h); err != nil {
			t.Fatal(err)
		}
		if h.CrowdSecMode != c.want {
			t.Errorf("stored %q + %s: mode %q, want %q", c.stored, c.in, h.CrowdSecMode, c.want)
		}
	}
	for _, c := range []struct {
		mode, typ string
		all, want bool
	}{{"", "l4", true, true}, {"off", "reverse_proxy", true, false}, {"on", "l4", false, true}, {"", "static", false, false}} {
		h := Host{Type: c.typ, CrowdSecMode: c.mode}
		h.ResolveCrowdSec(c.all)
		if h.CrowdSecEnabled != c.want {
			t.Errorf("CrowdSec mode %q type %s all %v: got %v", c.mode, c.typ, c.all, h.CrowdSecEnabled)
		}
	}
}

func TestGlobalBans(t *testing.T) {
	for _, c := range []struct {
		mode    string
		exclude bool
		want    bool
	}{{"", false, true}, {"", true, true}, {"on", false, true}, {"on", true, false}, {"off", true, true}} {
		h := Host{Fail2BanMode: c.mode, Threat: HostThreat{ExcludeGlobalBans: c.exclude}}
		if got := h.GlobalBans(); got != c.want {
			t.Errorf("mode %q exclude %v: %v, want %v", c.mode, c.exclude, got, c.want)
		}
	}
}

func TestNormalizeBanTarget(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":         "203.0.113.7",
		" 203.0.113.7 ":       "203.0.113.7",
		"203.0.113.0/24":      "203.0.113.0/24",
		"203.0.113.77/24":     "203.0.113.0/24",
		"203.0.113.7/32":      "203.0.113.7",
		"2001:db8::1":         "2001:db8::1",
		"2001:db8:1::5/48":    "2001:db8:1::/48",
		"2001:db8::1/128":     "2001:db8::1",
		"::ffff:203.0.113.7":  "203.0.113.7",
		"::ffff:10.1.2.3/104": "10.0.0.0/8",
	} {
		got, err := NormalizeBanTarget(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "not-an-ip", "203.0.113.0/33", "0.0.0.0/0", "::/0", "fe80::1%eth0", "203.0.113.0/", "2001:db8::/129"} {
		if got, err := NormalizeBanTarget(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestBanCovers(t *testing.T) {
	r := Ban{IP: "203.0.113.0/24"}
	if !r.IsRange() || !r.Covers("203.0.113.200") || r.Covers("203.0.114.1") || r.Covers("bad") {
		t.Error("IPv4 range coverage wrong")
	}
	if !(Ban{IP: "2001:db8::/32"}).Covers("2001:db8:ffff::1") {
		t.Error("IPv6 range coverage wrong")
	}
	if one := (Ban{IP: "198.51.100.4"}); one.IsRange() || !one.Covers("198.51.100.4") || one.Covers("198.51.100.5") {
		t.Error("single address coverage wrong")
	}
}
