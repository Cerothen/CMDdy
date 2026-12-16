package caddyfile

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

func addRedirects(t *testing.T) *Generator {
	t.Helper()
	db, gen, _ := buildScenario(t)
	if _, err := db.CreateHost(&models.Host{Name: "Moved", Hostnames: "moved.example.com", Type: models.TypeRedirect,
		Enabled: true, Port80: true, Port443: true, TLSMode: "global", RedirectTo: "https://new.example.com{uri}", RedirectCode: 301}); err != nil {
		t.Fatal(err)
	}
	hosts, _ := db.ListHosts()
	for _, h := range hosts {
		if h.Name == "App" {
			if _, err := db.CreateRoute(&models.Route{HostID: h.ID, PathMatcher: "/old/*", Type: models.TypeRedirect,
				RedirectTo: "/new{uri}", RedirectCode: 308}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return gen
}

// Redirect hosts and routes write redir with the chosen status code; targets with placeholders are quoted.
func TestRedirectHostAndRoute(t *testing.T) {
	out, err := addRedirects(t).Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"redir `https://new.example.com{uri}` 301\n", "redir `/new{uri}` 308\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

// A bad stored code falls back to 302, and an empty target writes nothing.
func TestWriteRedirectFallback(t *testing.T) {
	var b strings.Builder
	writeRedirect(&b, "/x", 200, "\t")
	writeRedirect(&b, " ", 301, "\t")
	if b.String() != "\tredir /x 302\n" {
		t.Errorf("got %q", b.String())
	}
}

// Caddy accepts the redirect host and route.
func TestRedirectCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_L4_BIN")
	gen := addRedirects(t)
	cmd := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate")
	if res, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("caddy adapt --validate failed: %v\n%s", err, res)
	}
}
