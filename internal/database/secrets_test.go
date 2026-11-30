package database

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestSecretsAtRest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cc.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 { // Windows has no Unix modes
		t.Errorf("key file mode %v, want 0600", st.Mode().Perm())
	}

	tc, err := db.GetTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	tc.DNSProvider, tc.DNSCredentials = "cloudflare", `{"api_token":"cf-super-secret"}`
	if err := db.SaveTLSConfig(tc); err != nil {
		t.Fatal(err)
	}
	sso := models.SSOSettings{Providers: []models.SSOProvider{{ID: "idp", Type: "oidc", Name: "IdP", ClientID: "c", ClientSecret: "sso-super-secret"}}}
	if err := db.SaveSSOSettings(sso); err != nil {
		t.Fatal(err)
	}

	// The raw columns hold ciphertext only.
	var rawDNS, rawSSO string
	if err := db.conn.QueryRow(`SELECT dns_credentials FROM tls_config WHERE id = 1`).Scan(&rawDNS); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT sso_settings FROM global_settings WHERE id = 1`).Scan(&rawSSO); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{"dns": rawDNS, "sso": rawSSO} {
		if !strings.HasPrefix(raw, sealedPrefix) || strings.Contains(raw, "super-secret") {
			t.Errorf("%s stored in plain text: %q", name, raw)
		}
	}

	// Values round-trip, also after reopening with the same key file.
	db.Close()
	db, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if tc, _ := db.GetTLSConfig(); tc.DNSCredentials != `{"api_token":"cf-super-secret"}` {
		t.Errorf("dns credentials = %q", tc.DNSCredentials)
	}
	if got := db.GetSSOSettings(); len(got.Providers) != 1 || got.Providers[0].ClientSecret != "sso-super-secret" {
		t.Errorf("sso settings = %+v", got)
	}

	// Legacy plain-text values are still read.
	if _, err := db.conn.Exec(`UPDATE tls_config SET dns_credentials = '{"api_token":"legacy"}' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if tc, _ := db.GetTLSConfig(); tc.DNSCredentials != `{"api_token":"legacy"}` {
		t.Errorf("legacy value = %q", tc.DNSCredentials)
	}
}

func TestSealRejectsWrongKey(t *testing.T) {
	a := &DB{key: make([]byte, 32)}
	b := &DB{key: append(make([]byte, 31), 1)}
	s, err := a.seal("secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.open(s); err == nil {
		t.Fatal("opened with the wrong key")
	}
	if got, _ := a.open(s); got != "secret" {
		t.Fatalf("round trip = %q", got)
	}
	if got, _ := a.seal(""); got != "" {
		t.Fatalf("empty value sealed to %q", got)
	}
}
