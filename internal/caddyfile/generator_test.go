package caddyfile

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestGenerateAndLineLevelInjection(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Save TLS with staging + cloudflare DNS-01
	err = db.SaveTLSConfig(&models.TLSConfig{
		AcmeEmail:      "ops@example.com",
		CertAuthority:  "staging",
		DNSProvider:    "cloudflare",
		DNSCredentials: `{"api_token":"cf-secret-token"}`,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create Forward Auth provider
	faID, err := db.CreateForwardAuth(&models.ForwardAuthProvider{
		Name:         "Authelia",
		URL:          "http://authelia:9091",
		AuthPath:     "/api/verify",
		TrustHeaders: "Remote-User\nRemote-Groups",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create Host with GeoIP whitelist, Forward Auth + bypass, reverse proxy + websocket
	hostID, err := db.CreateHost(&models.Host{
		Name:            "App",
		Hostnames:       "app.example.com",
		Type:            "reverse_proxy",
		Enabled:         true,
		Port80:          true,
		Port443:         true,
		DestScheme:      "http",
		DestHost:        "127.0.0.1",
		DestPort:        "3000",
		WebSocket:       true,
		TLSMode:         "global",
		ForwardAuthID:   &faID,
		AuthBypassPaths: "/health\n/public/*",
		GeoIPMode:       "whitelist",
		GeoIPCountries:  "US, CA",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Add nested static route
	_, err = db.CreateRoute(&models.Route{
		HostID:        hostID,
		PathMatcher:   "/static/*",
		Type:          "static",
		RootDir:       "/var/www/static",
		BrowseEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	gen := New(db, tmp, "http://127.0.0.1:2019")

	// Inspect base lines and insert custom block right after line 1 (opening brace)
	baseLines, err := gen.GetLineMap(hostID)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseLines) < 5 {
		t.Fatalf("expected >= 5 base lines, got %d", len(baseLines))
	}

	_, err = db.CreateCustomBlock(&models.CustomBlock{
		HostID:    hostID,
		AnchorRef: "anchor_test_1",
		LineIndex: 1,
		Content:   "header X-Injected \"true\"\nencode zstd gzip",
	})
	if err != nil {
		t.Fatal(err)
	}

	out, err := gen.Generate()
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	checks := []string{
		"admin 127.0.0.1:2019",
		"email ops@example.com",
		"acme_ca https://acme-staging-v02.api.letsencrypt.org/directory",
		"acme_dns cloudflare cf-secret-token",
		"not maxmind_geolocation",
		"allow_countries US CA",
		"not path /health /public/*",
		"forward_auth @auth_host_",
		"copy_headers Remote-User Remote-Groups",
		"handle /static/* {",
		"file_server browse",
		"# CC_ANCHOR:anchor_test_1",
		"header X-Injected \"true\"",
		"reverse_proxy http://127.0.0.1:3000 {",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("generated Caddyfile missing %q\n--- OUTPUT ---\n%s", want, out)
		}
	}

	// Verify exact line position in GetLineMap
	linesAfter, err := gen.GetLineMap(hostID)
	if err != nil {
		t.Fatal(err)
	}
	if len(linesAfter) < 4 || !strings.Contains(linesAfter[1].Content, "# CC_ANCHOR:anchor_test_1") {
		t.Fatalf("expected custom block spliced at index 1, got lines: %+v", linesAfter[:5])
	}
}
