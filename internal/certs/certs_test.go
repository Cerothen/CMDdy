package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeCert(t *testing.T, storage, issuer, name string, dns []string, lifetime time.Duration, age time.Duration) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: dns[0]},
		Issuer:       pkix.Name{CommonName: "Test CA"},
		DNSNames:     dns,
		NotBefore:    time.Now().Add(-age),
		NotAfter:     time.Now().Add(-age).Add(lifetime),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(storage, "certificates", issuer, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	kb, _ := x509.MarshalECPrivateKey(key)
	_ = os.WriteFile(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
}

func TestListLoadArchive(t *testing.T) {
	storage := t.TempDir()
	le := "acme-v02.api.letsencrypt.org-directory"
	writeCert(t, storage, le, "app.example.com", []string{"app.example.com"}, 90*24*time.Hour, 10*24*time.Hour)
	writeCert(t, storage, le, "wildcard_.example.com", []string{"*.example.com"}, 90*24*time.Hour, 80*24*time.Hour)
	writeCert(t, storage, "local", "old.lan", []string{"old.lan"}, 24*time.Hour, 48*time.Hour)

	list, err := List(storage)
	if err != nil || len(list) != 3 {
		t.Fatalf("List = %d certs, %v", len(list), err)
	}
	byName := map[string]Certificate{}
	for _, c := range list {
		byName[c.Name] = c
	}
	if c := byName["app.example.com"]; c.Status != "valid" || !c.HasKey || c.KeyType != "ECDSA P-256" || c.IssuerName != "app.example.com" {
		t.Errorf("app cert = %+v", c)
	}
	if c := byName["wildcard_.example.com"]; !c.Wildcard || c.Status != "expiring" {
		t.Errorf("wildcard cert = %+v", c)
	}
	if c := byName["old.lan"]; c.Status != "expired" || !c.Internal {
		t.Errorf("local cert = %+v", c)
	}
	if !Covers("*.example.com", "app.example.com") || Covers("*.example.com", "a.b.example.com") || Covers("*.example.com", "example.com") {
		t.Error("Covers mismatch")
	}

	if _, _, err := Files(storage, "../x/y"); err == nil {
		t.Error("path traversal accepted")
	}
	if _, _, err := Files(storage, le+"/.."); err == nil {
		t.Error("dot-dot name accepted")
	}
	crt, key, err := Files(storage, le+"/app.example.com")
	if err != nil || len(crt) == 0 || len(key) == 0 {
		t.Fatalf("Files: %v", err)
	}

	backup := filepath.Join(t.TempDir(), "backups")
	dest, err := Archive(storage, le+"/app.example.com", backup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "app.example.com.crt")); err != nil {
		t.Errorf("backup missing: %v", err)
	}
	if list, _ := List(storage); len(list) != 2 {
		t.Errorf("after archive: %d certs", len(list))
	}
}

func TestResolveStorageConfigured(t *testing.T) {
	data := t.TempDir()
	if err := os.MkdirAll(filepath.Join(data, "caddy-storage"), 0o700); err != nil {
		t.Fatal(err)
	}
	info := ResolveStorage("caddy-storage", data, "")
	if info.Dir != filepath.Join(data, "caddy-storage") || !info.Exists || info.Source != "global settings" {
		t.Errorf("ResolveStorage = %+v", info)
	}
}

func TestPathsRejectsTraversal(t *testing.T) {
	for _, id := range []string{"../x", "a/..", "a/b..c", "a/b/c", "a", ".../x"} {
		if _, _, _, _, err := paths(t.TempDir(), id); err == nil {
			t.Errorf("paths(%q) accepted", id)
		}
	}
	if _, _, _, _, err := paths(t.TempDir(), "acme/example.com"); err != nil {
		t.Errorf("valid id rejected: %v", err)
	}
}
