package caddyfile

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Without an ACME email or DNS provider Caddy must not ask a public CA for certificates.
func TestLocalCertsWithoutACME(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateHost(&models.Host{Name: "A", Hostnames: "auth.example.com", Type: "reverse_proxy", Enabled: true,
		Port80: true, Port443: true, DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000", TLSMode: "global"}); err != nil {
		t.Fatal(err)
	}
	gen := New(db, tmp, "http://127.0.0.1:2019")
	cases := []struct {
		tc    models.TLSConfig
		local bool
		want  string
	}{
		{models.TLSConfig{CertAuthority: "staging"}, true, ""},
		{models.TLSConfig{CertAuthority: "production"}, true, ""},
		{models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "local"}, true, ""},
		{models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "staging"}, false, "acme_ca https://acme-staging-v02"},
		{models.TLSConfig{AcmeEmail: "ops@example.com", CertAuthority: "production"}, false, "email ops@example.com"},
	}
	for i, c := range cases {
		tc := c.tc
		if err := db.SaveTLSConfig(&tc); err != nil {
			t.Fatal(err)
		}
		out, err := gen.Generate()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out, "\tlocal_certs\n"); got != c.local {
			t.Errorf("case %d: local_certs = %v, want %v\n%s", i, got, c.local, out)
		}
		if c.local && (strings.Contains(out, "acme_ca") || strings.Contains(out, "\temail ")) {
			t.Errorf("case %d: ACME options written with local certs", i)
		}
		if c.want != "" && !strings.Contains(out, c.want) {
			t.Errorf("case %d: missing %q", i, c.want)
		}
	}
}
