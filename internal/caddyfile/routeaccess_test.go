package caddyfile

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/testcaddy"

	"github.com/Cerothen/CMDdy/internal/models"
)

// A host whose /admin route has its own access control (LAN only + basic auth) while
// /api inherits the host's forward auth.
func routeAccessScenario(t *testing.T) (*Generator, string, int64, int64) {
	db, gen, tmp := buildScenario(t)
	hosts, _ := db.ListHosts()
	var app models.Host
	for _, h := range hosts {
		if h.Name == "App" {
			app = h
		}
	}
	grps, _ := db.ListBasicAuthGroups()
	gid := grps[0].ID
	rid, err := db.CreateRoute(&models.Route{HostID: app.ID, PathMatcher: "/admin/*", Type: "reverse_proxy", DestScheme: "http", DestHost: "127.0.0.1", DestPort: "9000",
		AccessOverride: true, Notes: "Admin panel\nLAN only", SortOrder: 5,
		Access: models.RouteAccess{LANOnly: true, BasicAuthGroupID: &gid, IPMatchType: "remote_ip", IPMatchValues: "192.168.0.0/16", RateLimit: models.HostRateLimit{Mode: "off"}}})
	if err != nil {
		t.Fatal(err)
	}
	return gen, tmp, app.ID, rid
}

func TestRouteAccessOverride(t *testing.T) {
	gen, _, _, rid := routeAccessScenario(t)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	out = expandSnippets(out)
	i := strings.Index(out, "handle /admin/* {")
	if i < 0 {
		t.Fatalf("no admin route:\n%s", out)
	}
	j := i + strings.Index(out[i:], "\n\t\t}\n")
	admin := out[i:j]
	for _, w := range []string{"# Admin panel", "not remote_ip private_ranges", "basic_auth", "remote_ip 192.168.0.0/16"} {
		if !strings.Contains(admin, w) {
			t.Errorf("admin route lacks %q:\n%s", w, admin)
		}
	}
	if strings.Contains(admin, "forward_auth") {
		t.Errorf("admin route still has the host's forward auth:\n%s", admin)
	}
	// /api inherits the host's forward auth, inside its own block, with the full path.
	k := strings.Index(out, "handle /api/* {")
	if k < 0 || !strings.Contains(out[k:k+3000], "forward_auth") {
		t.Errorf("api route lost the host's forward auth:\n%s", out)
	}
	if !strings.Contains(out, "uri strip_prefix /api") {
		t.Error("api route lost its strip prefix")
	}
	// Requests no route takes still get the host's rules.
	if !strings.Contains(out, "@cmddy_not_lan_root") {
		t.Error("root handler lacks the host's rules")
	}
	_ = rid
}

func TestRouteCodeScoped(t *testing.T) {
	gen, _, hostID, rid := routeAccessScenario(t)
	lines, err := gen.GetRouteLineMap(rid)
	if err != nil || len(lines) < 3 {
		t.Fatalf("route line map: %v %d", err, len(lines))
	}
	if !strings.HasPrefix(strings.TrimSpace(lines[0].Content), "handle /admin/*") || strings.TrimSpace(lines[len(lines)-1].Content) != "}" {
		t.Fatalf("route map is not the route block: %q ... %q", lines[0].Content, lines[len(lines)-1].Content)
	}
	if lines[len(lines)-1].InsertIndex != -1 || lines[0].InsertIndex != 1 {
		t.Fatalf("insert points: first %d last %d", lines[0].InsertIndex, lines[len(lines)-1].InsertIndex)
	}
	if !gen.RouteInsertAllowed(rid, 1) || gen.RouteInsertAllowed(rid, 0) || gen.RouteInsertAllowed(rid, len(lines)) {
		t.Fatal("route insert range wrong")
	}
	// The host editor can't put code inside the route.
	all, _ := gen.GetLineMap(hostID)
	for _, l := range all {
		if l.RouteID == rid && l.InsertIndex > 0 && l.RouteIndex != -1 {
			t.Fatalf("host editor offers an insert point inside the route: %+v", l)
		}
	}
	// Route code lands inside the route block.
	r := rid
	if _, err := gen.db.CreateCustomBlock(&models.CustomBlock{HostID: hostID, RouteID: &r, AnchorRef: "rt_1", LineIndex: 1, Content: "header X-Route-Code yes"}); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(out, "handle /admin/* {")
	j := strings.Index(out, "header X-Route-Code yes")
	if i < 0 || j < i || j > i+200 {
		t.Fatalf("route code not right after the handle line:\n%s", out)
	}
	// Code that would close the route is never used.
	if _, err := gen.db.CreateCustomBlock(&models.CustomBlock{HostID: hostID, RouteID: &r, AnchorRef: "rt_2", LineIndex: 2, Content: "}\nhandle /x {\n\trespond hi"}); err != nil {
		t.Fatal(err)
	}
	out, err = gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "\n\t\thandle /x {") {
		t.Fatalf("breakout code was used:\n%s", out)
	}
	rl, _ := gen.GetRouteLineMap(rid)
	found := false
	for _, l := range rl {
		if l.RouteCode {
			found = true
		}
	}
	if !found {
		t.Fatal("route code missing from the route's line map")
	}
}

func TestCheckRouteScopes(t *testing.T) {
	lines := []string{"\t\thandle /a/* {", "\t\t\trespond 1", "\t\t}", "\t\thandle /b {", "\t\t}"}
	if err := checkRouteScopes(lines, map[int64][2]int{1: {0, 2}}); err != nil {
		t.Fatal(err)
	}
	bad := []string{"\t\thandle /a/* {", "\t\t}", "\t\thandle /evil {", "\t\t}"}
	if err := checkRouteScopes(bad, map[int64][2]int{1: {0, 3}}); err == nil {
		t.Fatal("early close not detected")
	}
}

func TestRouteAccessCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	gen, _, _, _ := routeAccessScenario(t)
	gen.SetFeatures(func() (Features, bool) {
		return Features{L4: true, GeoIP: true, Fail2Ban: true, CrowdSec: true, RateLimit: true, Security: true}, true
	})
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejects it: %v\n%s\n%s", err, res, out)
	}
}

// A route with only its own threat blocking keeps the host's access control: the
// access fields stored on the route are not used.
func TestRouteThreatOverrideOnly(t *testing.T) {
	gen, _, hid, _ := routeAccessScenario(t)
	if _, err := gen.db.CreateRoute(&models.Route{HostID: hid, PathMatcher: "/thr/*", Type: "reverse_proxy", DestScheme: "http", DestHost: "127.0.0.1", DestPort: "9001",
		ThreatOverride: true, SortOrder: 6,
		Access: models.RouteAccess{IPMatchType: "remote_ip", IPMatchValues: "203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	out = expandSnippets(out)
	i := strings.Index(out, "handle /thr/* {")
	if i < 0 {
		t.Fatalf("no threat-only route:\n%s", out)
	}
	j := i + strings.Index(out[i:], "\n\t\t}\n")
	blk := out[i:j]
	if !strings.Contains(blk, "forward_auth") {
		t.Errorf("threat-only route lost the host's forward auth:\n%s", blk)
	}
	if strings.Contains(blk, "203.0.113.0/24") {
		t.Errorf("threat-only route used its stored access rules:\n%s", blk)
	}
}
