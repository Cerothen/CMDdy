package database

import (
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// A DNS provider saved before multi-provider support becomes the default list entry.
func TestDNSProviderMigrationAndDefaultSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cc.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveTLSConfig(&models.TLSConfig{CertAuthority: "production", DNSProvider: "cloudflare", DNSCredentials: `{"api_token":"tok1"}`}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	list, err := db.ListDNSProviderConfigs()
	if err != nil || len(list) != 1 || list[0].Provider != "cloudflare" || list[0].Credentials != `{"api_token":"tok1"}` {
		t.Fatalf("migrated list = %+v, %v", list, err)
	}
	tc, _ := db.GetTLSConfig()
	if tc.DNSProviderID != list[0].ID {
		t.Fatalf("default id = %d, want %d", tc.DNSProviderID, list[0].ID)
	}
	// Editing the default updates the copy in the TLS config.
	list[0].Credentials = `{"api_token":"tok2"}`
	if err := db.UpdateDNSProviderConfig(&list[0]); err != nil {
		t.Fatal(err)
	}
	if tc, _ = db.GetTLSConfig(); tc.DNSCredentials != `{"api_token":"tok2"}` {
		t.Fatalf("default not synced: %q", tc.DNSCredentials)
	}
	// Deleting it leaves no default and points wildcards back at the default.
	wid, _ := db.CreateWildcardCert(&models.WildcardCert{Domain: "example.com", Enabled: true, DNSProviderID: list[0].ID})
	if err := db.DeleteDNSProviderConfig(list[0].ID); err != nil {
		t.Fatal(err)
	}
	if tc, _ = db.GetTLSConfig(); tc.DNSProvider != "" || tc.DNSProviderID != 0 {
		t.Fatalf("default kept after delete: %+v", tc)
	}
	ws, _ := db.ListWildcardCerts()
	if len(ws) != 1 || ws[0].ID != wid || ws[0].DNSProviderID != 0 {
		t.Fatalf("wildcards = %+v", ws)
	}
}

// v28 gives wildcards that followed the default their own provider; clearing the default,
// and adding the first provider after a wildcard, keep every wildcard on a provider.
func TestWildcardsKeepProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wild27.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	provider := func() int64 {
		t.Helper()
		ws, err := db.ListWildcardCerts()
		if err != nil || len(ws) != 1 {
			t.Fatalf("wildcards = %+v, %v", ws, err)
		}
		return ws[0].DNSProviderID
	}
	if _, err := db.CreateWildcardCert(&models.WildcardCert{Domain: "example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	id, err := db.CreateDNSProviderConfig(&models.DNSProviderConfig{Name: "Main", Provider: "cloudflare", Credentials: `{"api_token":"tok"}`})
	if err != nil {
		t.Fatal(err)
	}
	if got := provider(); got != id {
		t.Errorf("first provider: wildcard uses %d, want %d", got, id)
	}
	if err := db.SaveTLSConfig(&models.TLSConfig{CertAuthority: "production", DNSProviderID: id, DNSProvider: "cloudflare", DNSCredentials: `{"api_token":"tok"}`}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`UPDATE wildcard_certs SET dns_provider_id = 0`, `PRAGMA user_version = 27`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := provider(); got != id {
		t.Errorf("after upgrade: wildcard uses %d, want %d", got, id)
	}
	if tc, _ := db.GetTLSConfig(); tc.DNSProviderID != id {
		t.Errorf("upgrade changed the default to %d", tc.DNSProviderID)
	}
	if err := db.SaveTLSConfig(&models.TLSConfig{CertAuthority: "production"}); err != nil {
		t.Fatal(err)
	}
	if got := provider(); got != id {
		t.Errorf("after clearing the default: wildcard uses %d, want %d", got, id)
	}
}
