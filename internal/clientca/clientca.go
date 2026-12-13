// Package clientca is CMDdy's client certificate authority: it creates the CA, issues
// client certificates (with a new key or from a CSR), signs the revocation list (CRL)
// that Caddy's revocation check reads, and packs certificates as PKCS#12 for browsers.
package clientca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// CALifetime is how long a new CA is valid.
const CALifetime = 10 * 365 * 24 * time.Hour

// CRLLifetime is how long a signed revocation list stays valid; CMDdy signs a new one
// daily and whenever a certificate is revoked.
const CRLLifetime = 7 * 24 * time.Hour

// backdate covers small clock differences between CMDdy and the clients.
const backdate = 5 * time.Minute

// Signed is a new certificate and, when CMDdy made the key, its private key.
type Signed struct {
	CertPEM     string
	KeyPEM      string // empty when the request came with a CSR
	Serial      *big.Int
	Fingerprint string
	NotBefore   time.Time
	NotAfter    time.Time
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// Fingerprint is the SHA-256 of a DER certificate, hex encoded.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func newKey() (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func encodeCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// NewCA creates a self-signed CA certificate and its key.
func NewCA(name string, now time.Time) (*Signed, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "CMDdy Client CA"
	}
	key, keyPEM, err := newKey()
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"CMDdy"}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CALifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &Signed{CertPEM: encodeCert(der), KeyPEM: keyPEM, Serial: sn, Fingerprint: Fingerprint(der), NotBefore: tpl.NotBefore, NotAfter: tpl.NotAfter}, nil
}

// CA is a loaded certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Load parses a CA certificate and its private key.
func Load(certPEM, keyPEM string) (*CA, error) {
	cb, _ := pem.Decode([]byte(certPEM))
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, errors.New("the CA certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode([]byte(keyPEM))
	if kb == nil {
		return nil, errors.New("the CA key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("the CA key can't sign")
	}
	return &CA{Cert: cert, Key: signer}, nil
}

// Request describes a client certificate to issue.
type Request struct {
	CommonName string
	UserID     int64  // -1: not linked to a CMDdy user; 0: the config.yaml admin
	UserURI    string // URI SAN identifying the linked user (empty when not linked)
	Days       int
	CSRPEM     string // optional: sign this request instead of making a key
}

// ParseCSR reads and checks a PEM certificate signing request.
func ParseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode([]byte(strings.TrimSpace(csrPEM)))
	if b == nil || (b.Type != "CERTIFICATE REQUEST" && b.Type != "NEW CERTIFICATE REQUEST") {
		return nil, errors.New("the request is not a PEM certificate signing request")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the request's signature is invalid: %w", err)
	}
	return csr, nil
}

// Issue signs a client certificate. Only the common name and the user link come from
// the request: anything else a CSR asks for (other names, CA rights) is ignored.
func (ca *CA) Issue(req Request, now time.Time) (*Signed, error) {
	if req.Days < 1 {
		return nil, errors.New("the lifetime must be at least one day")
	}
	cn := strings.TrimSpace(req.CommonName)
	var pub crypto.PublicKey
	keyPEM := ""
	if strings.TrimSpace(req.CSRPEM) != "" {
		csr, err := ParseCSR(req.CSRPEM)
		if err != nil {
			return nil, err
		}
		pub = csr.PublicKey
		if cn == "" {
			cn = csr.Subject.CommonName
		}
	} else {
		key, kp, err := newKey()
		if err != nil {
			return nil, err
		}
		pub, keyPEM = key.Public(), kp
	}
	if cn == "" {
		return nil, errors.New("a common name is required")
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(time.Duration(req.Days) * 24 * time.Hour)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"CMDdy"}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	if req.UserURI != "" {
		u, err := url.Parse(req.UserURI)
		if err != nil {
			return nil, err
		}
		tpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, err
	}
	return &Signed{CertPEM: encodeCert(der), KeyPEM: keyPEM, Serial: sn, Fingerprint: Fingerprint(der), NotBefore: tpl.NotBefore, NotAfter: tpl.NotAfter}, nil
}

// Revoked is a revoked certificate in the revocation list.
type Revoked struct {
	Serial string // decimal
	At     time.Time
}

// CRL signs a PEM revocation list of the given certificates.
func (ca *CA) CRL(revoked []Revoked, number int64, now time.Time) (string, error) {
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		sn, ok := new(big.Int).SetString(r.Serial, 10)
		if !ok {
			return "", fmt.Errorf("invalid serial %q", r.Serial)
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: sn, RevocationTime: r.At.UTC()})
	}
	tpl := &x509.RevocationList{
		RevokedCertificateEntries: entries,
		Number:                    big.NewInt(number),
		ThisUpdate:                now.Add(-backdate),
		NextUpdate:                now.Add(CRLLifetime),
	}
	der, err := x509.CreateRevocationList(rand.Reader, tpl, ca.Cert, ca.Key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})), nil
}

// PKCS12 packs a certificate, its key and the CA certificate into a password-protected
// PKCS#12 file that browsers and operating systems import.
func PKCS12(certPEM, keyPEM, caPEM, password string) ([]byte, error) {
	cb, _ := pem.Decode([]byte(certPEM))
	kb, _ := pem.Decode([]byte(keyPEM))
	ab, _ := pem.Decode([]byte(caPEM))
	if cb == nil || kb == nil || ab == nil {
		return nil, errors.New("the certificate, key or CA is not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(ab.Bytes)
	if err != nil {
		return nil, err
	}
	return pkcs12.Modern.Encode(key, cert, []*x509.Certificate{caCert}, password)
}
