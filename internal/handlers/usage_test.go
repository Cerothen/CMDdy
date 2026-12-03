package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// A forward auth provider linked only through a route's own access settings is in use.
func TestAccessUsageCountsRouteAccess(t *testing.T) {
	h, mux := routeTestServer(t)
	fa, err := h.db.CreateForwardAuth(&models.ForwardAuthProvider{Name: "SSO", URL: "http://sso:9000", AuthPath: "/auth"})
	if err != nil {
		t.Fatal(err)
	}
	host := explainHost(t, h, nil)
	if _, err := h.db.CreateRoute(&models.Route{HostID: host.ID, PathMatcher: "/admin/*", Type: "reverse_proxy", DestHost: "10.0.0.3", DestPort: "80",
		AccessOverride: true, Access: models.RouteAccess{ForwardAuthID: &fa}}); err != nil {
		t.Fatal(err)
	}
	ck := login(t, mux, "superadmin", "secret123")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, routeRequest(http.MethodGet, "/api/access-usage", ck))
	var out map[string]map[string]struct {
		Hosts []usageRef `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	b, ok := out["forward_auth"][jsonInt(fa)]
	if !ok || len(b.Hosts) != 1 || b.Hosts[0].Name != "Shop (route)" {
		t.Fatalf("forward auth usage: %s", rec.Body.String())
	}
}
