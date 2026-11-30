package plugins

import (
	"strings"
	"testing"
	"time"
)

func TestPluginShortName(t *testing.T) {
	cases := map[string]string{
		"github.com/mholt/caddy-l4":                              "l4",
		"github.com/caddy-dns/cloudflare":                        "cloud",
		"github.com/Javex/caddy-fail2ban@main":                   "fail2",
		"github.com/hslatman/caddy-crowdsec-bouncer/http":        "crowd",
		"github.com/hslatman/caddy-crowdsec-bouncer/layer4":      "crowd",
		"github.com/porech/caddy-maxmind-geolocation":            "maxmi",
		"github.com/greenpau/caddy-security/v2@v2.0.0":           "secur",
		"github.com/hslatman/caddy-crowdsec-bouncer/appsec@v0.1": "appse",
	}
	for in, want := range cases {
		if got := pluginShortName(in); got != want {
			t.Errorf("pluginShortName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBinaryNameDedupes(t *testing.T) {
	at := time.Date(2026, 11, 29, 14, 2, 39, 0, time.UTC)
	name := BinaryName([]string{
		"github.com/mholt/caddy-l4",
		"github.com/hslatman/caddy-crowdsec-bouncer/http",
		"github.com/hslatman/caddy-crowdsec-bouncer/layer4",
	}, at)
	if !strings.HasPrefix(name, "caddy_l4-crowd_20261129-140239") {
		t.Fatalf("unexpected name %q", name)
	}
	if std := BinaryName(nil, at); !strings.HasPrefix(std, "caddy_std_20261129-140239") {
		t.Fatalf("unexpected standard name %q", std)
	}
}
