package caddyfile

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// Custom main ports: Caddy's global options carry them, bare site addresses use them,
// and HTTP->HTTPS redirects name the HTTPS port.
func TestMainPorts(t *testing.T) {
	db, gen, tmp := buildScenario(t)
	gen.SetDefaultPorts(10080, 10443)
	if hp, sp := gen.MainPorts(); hp != 10080 || sp != 10443 {
		t.Fatalf("defaults: %d %d", hp, sp)
	}
	gs, _ := db.GetGlobalSettings()
	gs.HTTPPort, gs.HTTPSPort = 8080, 8443
	gs.GlobalForceHTTPS = true
	if err := db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	if hp, sp := gen.MainPorts(); hp != 8080 || sp != 8443 {
		t.Fatalf("settings: %d %d", hp, sp)
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"http_port 8080", "https_port 8443"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
	if strings.Contains(out, ":443") && !strings.Contains(out, ":8443") {
		t.Errorf("still uses 443:\n%s", out)
	}
	if bin := testcaddy.Path(testcaddy.Full, "CADDY_FULL_BIN"); bin != "" {
		res, err := exec.Command(bin, "adapt", "--config", filepath.Join(tmp, "Caddyfile"), "--adapter", "caddyfile", "--validate").CombinedOutput()
		if err != nil {
			t.Fatalf("caddy rejects it: %v\n%s\n%s", err, res, out)
		}
	}
}

func TestACMEProfile(t *testing.T) {
	db, gen, tmp := buildScenario(t)
	tc, _ := db.GetTLSConfig()
	tc.AcmeEmail, tc.CertAuthority, tc.ACMEProfile = "a@example.com", "staging", "shortlived"
	if err := db.SaveTLSConfig(tc); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "cert_issuer acme https://acme-staging-v02.api.letsencrypt.org/directory {\n\t\tprofile shortlived") || strings.Contains(out, "acme_ca") {
		t.Fatalf("profile issuer missing:\n%s", out[:600])
	}
	if bin := testcaddy.Path(testcaddy.Full, "CADDY_FULL_BIN"); bin != "" {
		if res, err := exec.Command(bin, "adapt", "--config", filepath.Join(tmp, "Caddyfile"), "--adapter", "caddyfile", "--validate").CombinedOutput(); err != nil {
			t.Fatalf("caddy rejects it: %v\n%s", err, res)
		}
	}
	tc.CertAuthority = "zerossl"
	_ = db.SaveTLSConfig(tc)
	out, _ = gen.Generate()
	if strings.Contains(out, "profile shortlived") {
		t.Fatal("profile used with ZeroSSL")
	}
}
