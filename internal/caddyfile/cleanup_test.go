package caddyfile

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// certScenario is a database with public ACME, a renewal window and a host.
// Cloudflare API tokens in the shape the provider accepts (it rejects short ones).
const (
	cfMainToken  = "main-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfOtherToken = "other-token-bbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func certScenario(t *testing.T) (*database.DB, *Generator, string) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SaveTLSConfig(&models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "production", RenewalWindowRatio: 0.5}); err != nil {
		t.Fatal(err)
	}
	// Two DNS-01 providers: the default and one picked by a wildcard.
	def, _ := db.CreateDNSProviderConfig(&models.DNSProviderConfig{Name: "Main", Provider: "cloudflare", Credentials: `{"api_token":"` + cfMainToken + `"}`})
	other, _ := db.CreateDNSProviderConfig(&models.DNSProviderConfig{Name: "Other", Provider: "cloudflare", Credentials: `{"api_token":"` + cfOtherToken + `"}`})
	if err := db.SetDefaultDNSProvider(def); err != nil {
		t.Fatal(err)
	}
	_, _ = db.CreateWildcardCert(&models.WildcardCert{Domain: "example.com", Enabled: true})
	_, _ = db.CreateWildcardCert(&models.WildcardCert{Domain: "example.org", Enabled: true, DNSProviderID: other})
	if _, err := db.CreateHost(&models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Enabled: true, Port443: true,
		DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000"}); err != nil {
		t.Fatal(err)
	}
	return db, New(db, tmp), tmp
}

func TestRenewalWindowRatioGlobalOption(t *testing.T) {
	t.Parallel()
	_, gen, _ := certScenario(t)
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "\trenewal_window_ratio 0.5\n") {
		t.Fatalf("no renewal_window_ratio in:\n%s", out)
	}
}

// TestCertScenarioCaddyValidate checks the certificate options with a real Caddy.
func TestCertScenarioCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_L4_BIN")
	_, gen, _ := certScenario(t)
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy adapt --validate failed: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
	}
}

// The default provider is Caddy's acme_dns; a wildcard with its own provider gets tls { dns ... }.
func TestWildcardOwnDNSProvider(t *testing.T) {
	t.Parallel()
	_, gen, _ := certScenario(t)
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\tacme_dns cloudflare " + cfMainToken + "\n", "*.example.org {\n\ttls {\n\t\tdns cloudflare " + cfOtherToken + "\n\t}\n", "*.example.com {\n\t# Access log"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
