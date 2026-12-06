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
