package sso

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

// SAMLKeys loads (or creates) CMDdy's SAML service provider key and certificate
// in dir (data/sso).
func SAMLKeys(dir string) (*rsa.PrivateKey, *x509.Certificate, error) {
	crtPath, keyPath := filepath.Join(dir, "saml-sp.crt"), filepath.Join(dir, "saml-sp.key")
	if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		key, ok := c.PrivateKey.(*rsa.PrivateKey)
		cert, perr := x509.ParseCertificate(c.Certificate[0])
		if ok && perr == nil {
			return key, cert, nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "CMDdy SAML service provider"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(20 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return key, cert, err
}

var (
	mdMu    sync.Mutex
	mdCache = map[string]struct {
		ed *saml.EntityDescriptor
		at time.Time
	}{}
)

// IDPMetadata parses pasted metadata XML, or fetches (and caches for an hour) it from url.
func IDPMetadata(metadataURL, metadataXML string) (*saml.EntityDescriptor, error) {
	if strings.TrimSpace(metadataXML) != "" {
		return samlsp.ParseMetadata([]byte(metadataXML))
	}
	if metadataURL == "" {
		return nil, errors.New("set the identity provider's metadata URL or paste its metadata XML")
	}
	u, err := url.Parse(metadataURL)
	if err != nil || u.Scheme != "https" && !(u.Scheme == "http" && isLocalHost(u.Hostname())) {
		return nil, errors.New("the metadata URL must be https://")
	}
	mdMu.Lock()
	c, ok := mdCache[metadataURL]
	mdMu.Unlock()
	if ok && time.Since(c.at) < time.Hour {
		return c.ed, nil
	}
	resp, err := httpClient.Get(metadataURL)
	if err != nil {
		return nil, fmt.Errorf("fetching IdP metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching IdP metadata: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	ed, err := samlsp.ParseMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("IdP metadata: %w", err)
	}
	mdMu.Lock()
	mdCache[metadataURL] = struct {
		ed *saml.EntityDescriptor
		at time.Time
	}{ed, time.Now()}
	mdMu.Unlock()
	return ed, nil
}

// ServiceProvider builds the SAML service provider for one provider. base is CMDdy's
// public URL and id the provider slug.
func ServiceProvider(base, id string, key *rsa.PrivateKey, cert *x509.Certificate, idp *saml.EntityDescriptor) (*saml.ServiceProvider, error) {
	md, err := url.Parse(base + "/api/sso/" + id + "/metadata")
	if err != nil {
		return nil, err
	}
	acs, err := url.Parse(base + "/api/sso/" + id + "/acs")
	if err != nil {
		return nil, err
	}
	return &saml.ServiceProvider{
		EntityID:          md.String(),
		Key:               key,
		Certificate:       cert,
		MetadataURL:       *md,
		AcsURL:            *acs,
		IDPMetadata:       idp,
		HTTPClient:        httpClient,
		AllowIDPInitiated: false,
		AuthnNameIDFormat: saml.UnspecifiedNameIDFormat,
	}, nil
}

// SAMLAttributes flattens an assertion's attributes (by Name and FriendlyName) and
// adds the subject NameID as "NameID".
func SAMLAttributes(a *saml.Assertion) map[string][]string {
	out := map[string][]string{}
	if a.Subject != nil && a.Subject.NameID != nil {
		out["NameID"] = []string{a.Subject.NameID.Value}
	}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			var vals []string
			for _, v := range at.Values {
				vals = append(vals, strings.TrimSpace(v.Value))
			}
			if at.Name != "" {
				out[at.Name] = append(out[at.Name], vals...)
			}
			if at.FriendlyName != "" && at.FriendlyName != at.Name {
				out[at.FriendlyName] = append(out[at.FriendlyName], vals...)
			}
		}
	}
	return out
}
