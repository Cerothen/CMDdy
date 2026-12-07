package caddyfile

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// A route's request history choice also covers requests the host's own access rules
// reject before any route runs: its tag is set ahead of those rules.
func TestRouteLogTagBeforeHostAccessRules(t *testing.T) {
	g, _ := protectGen(t, "http://localhost:2019")
	hid, err := g.db.CreateHost(&models.Host{Name: "M", Hostnames: "m.example.com", Type: "reverse_proxy", Enabled: true,
		Port443: true, DestHost: "10.0.0.1", DestPort: "80", LANOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	fed, _ := g.db.CreateRoute(&models.Route{HostID: hid, PathMatcher: "/_matrix/federation*", Type: "reverse_proxy",
		DestHost: "10.0.0.1", DestPort: "8008", RequestLog: models.HostRequestLog{Mode: "off"}})
	_, _ = g.db.CreateRoute(&models.Route{HostID: hid, PathMatcher: "/_matrix/*", Type: "reverse_proxy",
		DestHost: "10.0.0.1", DestPort: "8008", SortOrder: 1})
	out, err := g.Generate()
	if err != nil {
		t.Fatal(err)
	}
	tag := "log_append @cmddy_rl_" + itoaT(fed) + " <cmddy_route " + itoaT(fed)
	def := "@cmddy_rl_" + itoaT(fed) + " path /_matrix/federation*"
	ti, di, li := strings.Index(out, tag), strings.Index(out, def), strings.Index(out, "@cmddy_not_lan")
	if ti < 0 || di < 0 || li < 0 || ti > li || di > ti {
		t.Fatalf("route tag missing or after the host's LAN-only rule (tag %d, def %d, lan %d):\n%s", ti, di, li, out)
	}
}

func itoaT(n int64) string { return strconv.FormatInt(n, 10) }
