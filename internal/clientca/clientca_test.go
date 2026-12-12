package clientca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func testCA(t *testing.T) (*Signed, *CA) {
	t.Helper()
	s, err := NewCA("Test CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := Load(s.CertPEM, s.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Cert.IsCA || ca.Cert.Subject.CommonName != "Test CA" {
		t.Fatalf("bad CA certificate: %+v", ca.Cert.Subject)
	}
	return s, ca
}

func parse(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		t.Fatal("not PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// An issued certificate chains to the CA, is for client authentication only and names
// the linked user in its URI SAN.
func TestIssueWithNewKey(t *testing.T) {
	_, ca := testCA(t)
	s, err := ca.Issue(Request{CommonName: "alice", UserURI: "urn:cmddy:user:7", Days: 30}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyPEM == "" {
		t.Fatal("no key")
	}
	c := parse(t, s.CertPEM)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("does not verify: %v", err)
	}
	if c.IsCA || len(c.URIs) != 1 || c.URIs[0].String() != "urn:cmddy:user:7" || c.Subject.CommonName != "alice" {
		t.Fatalf("unexpected certificate: CA=%v URIs=%v CN=%q", c.IsCA, c.URIs, c.Subject.CommonName)
	}
	if c.SerialNumber.String() != s.Serial.String() || s.Fingerprint != Fingerprint(c.Raw) {
		t.Fatal("serial or fingerprint mismatch")
	}
	if d := c.NotAfter.Sub(time.Now()); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("lifetime %v", d)
	}
}

// A CSR keeps its key; only its public key is used (it can't ask for CA rights).
func TestIssueFromCSR(t *testing.T) {
	_, ca := testCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "device"}, DNSNames: []string{"evil.example.com"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	s, err := ca.Issue(Request{CSRPEM: csr, Days: 10}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyPEM != "" {
		t.Fatal("made a key for a CSR")
	}
	c := parse(t, s.CertPEM)
	if c.Subject.CommonName != "device" || len(c.DNSNames) != 0 || c.IsCA {
		t.Fatalf("CSR fields leaked: %+v %v", c.Subject, c.DNSNames)
	}
	if !c.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatal("not the CSR's key")
	}
	if _, err := ca.Issue(Request{CSRPEM: "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n", Days: 1}, time.Now()); err == nil {
		t.Fatal("accepted a broken CSR")
	}
	if _, err := ca.Issue(Request{Days: 1}, time.Now()); err == nil {
		t.Fatal("issued without a common name")
	}
}

// The revocation list is signed by the CA and lists the revoked serials.
func TestCRL(t *testing.T) {
	_, ca := testCA(t)
	s, _ := ca.Issue(Request{CommonName: "bob", Days: 5}, time.Now())
	p, err := ca.CRL([]Revoked{{Serial: s.Serial.String(), At: time.Now()}}, 3, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(p))
	if b == nil || b.Type != "X509 CRL" {
		t.Fatalf("not a PEM CRL: %q", p)
	}
	crl, err := x509.ParseRevocationList(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(ca.Cert); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(s.Serial) != 0 || crl.Number.Int64() != 3 {
		t.Fatalf("unexpected CRL: %+v", crl)
	}
	if !crl.NextUpdate.After(time.Now().Add(6 * 24 * time.Hour)) {
		t.Fatalf("next update too soon: %v", crl.NextUpdate)
	}
	if _, err := ca.CRL([]Revoked{{Serial: "x1"}}, 1, time.Now()); err == nil {
		t.Fatal("accepted a bad serial")
	}
}

// The PKCS#12 bundle opens with its password and holds the key, certificate and CA.
func TestPKCS12(t *testing.T) {
	caSigned, ca := testCA(t)
	s, _ := ca.Issue(Request{CommonName: "carol", Days: 5}, time.Now())
	p12, err := PKCS12(s.CertPEM, s.KeyPEM, caSigned.CertPEM, "secret")
	if err != nil {
		t.Fatal(err)
	}
	key, cert, chain, err := pkcs12.DecodeChain(p12, "secret")
	if err != nil {
		t.Fatal(err)
	}
	if key == nil || cert.Subject.CommonName != "carol" || len(chain) != 1 || !chain[0].IsCA {
		t.Fatal("unexpected PKCS#12 content")
	}
	if _, _, _, err := pkcs12.DecodeChain(p12, "wrong"); err == nil {
		t.Fatal("opened with the wrong password")
	}
}
