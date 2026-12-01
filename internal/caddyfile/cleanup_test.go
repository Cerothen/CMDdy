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
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_L4_BIN")
	_, gen, tmp := certScenario(t)
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", filepath.Join(tmp, "Caddyfile"), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy adapt --validate failed: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
	}
}
