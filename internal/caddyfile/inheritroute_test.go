package caddyfile

import (
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// An "inherit" route serves the host's own target under the route's access control.
func TestInheritRoute(t *testing.T) {
	t.Parallel()
	db, gen, _ := buildScenario(t)
	hosts, _ := db.ListHosts()
	var app models.Host
	for _, h := range hosts {
		if h.Name == "App" {
			app = h
		}
	}
	if _, err := db.CreateRoute(&models.Route{HostID: app.ID, PathMatcher: "/public/*", Type: models.RouteTypeInherit,
		AccessOverride: true, Access: models.RouteAccess{RateLimit: models.HostRateLimit{Mode: "off"}}}); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(out, "handle /public/* {")
	if i < 0 {
		t.Fatalf("inherit route missing:\n%s", out)
	}
	block := out[i:]
	if j := strings.Index(block, "\n\t\t}\n"); j > 0 {
		block = block[:j]
	}
	if !strings.Contains(block, "reverse_proxy") || !strings.Contains(block, app.DestHost) {
		t.Errorf("inherit route doesn't proxy to the host's upstream %s:\n%s", app.DestHost, block)
	}
}
