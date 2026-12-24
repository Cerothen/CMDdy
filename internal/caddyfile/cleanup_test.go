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
	if err := db.SaveTLSConfig(&models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "production", RenewalWindowRatio: 0.5, DNSProviderID: def,
		DNSProvider: "cloudflare", DNSCredentials: `{"api_token":"` + cfMainToken + `"}`}); err != nil {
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
	_, gen, _ := certScenario(t)
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\tacme_dns cloudflare " + cfMainToken + "\n", "*.example.org, example.org {\n\ttls {\n\t\tdns cloudflare " + cfOtherToken + "\n\t}\n", "*.example.com, example.com {\n\t# Access log"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// With no default provider, wildcards keep theirs, names in their domains that the wildcard
// doesn't cover use the same provider, and other domains use the HTTP and TLS-ALPN challenges.
func TestNoDefaultDNSProvider(t *testing.T) {
	db, gen, _ := certScenario(t)
	if err := db.SaveTLSConfig(&models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "production"}); err != nil {
		t.Fatal(err)
	}
	for _, names := range []string{"example.org", "a.b.example.com", "site.example.net", "example.com\nwww.example.net"} {
		if _, err := db.CreateHost(&models.Host{Name: names[:5], Hostnames: names, Type: "reverse_proxy", Enabled: true, Port443: true,
			DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000", TLSMode: "global"}); err != nil {
			t.Fatal(err)
		}
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "acme_dns") {
		t.Errorf("global acme_dns without a default provider:\n%s", out)
	}
	mainDNS, otherDNS := "dns cloudflare "+cfMainToken, "dns cloudflare "+cfOtherToken
	for addr, want := range map[string]string{
		"*.example.com {": mainDNS, "*.example.org {": otherDNS, // the wildcards themselves
		"https://example.org {": otherDNS, "https://a.b.example.com {": mainDNS,
		"https://app.example.com {": "", "https://site.example.net {": "", // covered by the wildcard; outside every wildcard
	} {
		block := siteBlock(t, out, addr)
		if want == "" && strings.Contains(block, "dns cloudflare") || !strings.Contains(block, want) {
			t.Errorf("%s: want %q in:\n%s", addr, want, block)
		}
	}
	if !strings.Contains(out, "don't share one DNS-01 provider") {
		t.Errorf("no note on the host that mixes domains:\n%s", out)
	}
}
