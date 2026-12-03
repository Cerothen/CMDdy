// Package certs reads the certificates Caddy keeps in its file-system storage.
package certs

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Certificate describes one certificate in Caddy's storage.
type Certificate struct {
	ID          string    `json:"id"`     // "<issuer>/<name>", used in API paths
	Issuer      string    `json:"issuer"` // storage folder of the issuer, e.g. acme-v02.api.letsencrypt.org-directory
	IssuerName  string    `json:"issuer_name"`
	Name        string    `json:"name"` // storage name, e.g. example.com or wildcard_.example.com
	Subject     string    `json:"subject"`
	Names       []string  `json:"names"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	DaysLeft    int       `json:"days_left"`
	Status      string    `json:"status"` // valid, expiring, expired
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"` // SHA-256 of the leaf
	KeyType     string    `json:"key_type"`
	HasKey      bool      `json:"has_key"`
	Wildcard    bool      `json:"wildcard"`
	Staging     bool      `json:"staging"`
	Internal    bool      `json:"internal"`
	ChainLength int       `json:"chain_length"`
	Modified    time.Time `json:"modified"`
	Error       string    `json:"error,omitempty"`
}

// Authority is Caddy's local (internal) certificate authority.
type Authority struct {
	Subject   string    `json:"subject"`
	NotAfter  time.Time `json:"not_after"`
	RootPath  string    `json:"root_path"`
	Available bool      `json:"available"`
}

// StorageInfo says where certificates were looked for.
type StorageInfo struct {
	Dir    string `json:"dir"`
	Source string `json:"source"` // "global settings", "caddy environ", "default location"
	Exists bool   `json:"exists"`
}

var environRe = regexp.MustCompile(`(?m)^caddy\.AppDataDir=(.+)$`)

// ResolveStorage finds Caddy's storage folder: the configured one, else the one the Caddy
// binary reports (`caddy environ`), else Caddy's default for this OS.
func ResolveStorage(configured, dataDir, caddyBin string) StorageInfo {
	info := StorageInfo{}
	switch {
	case strings.TrimSpace(configured) != "":
		d := strings.TrimSpace(configured)
		if !filepath.IsAbs(d) {
			d = filepath.Join(dataDir, d)
		}
		info.Dir, info.Source = d, "global settings"
	default:
		if caddyBin != "" {
			cmd := exec.Command(caddyBin, "environ")
			if out, err := cmd.Output(); err == nil {
				if m := environRe.FindStringSubmatch(string(out)); m != nil {
					info.Dir, info.Source = strings.TrimSpace(m[1]), "reported by Caddy"
				}
			}
		}
		if info.Dir == "" {
			info.Dir, info.Source = defaultAppDataDir(), "Caddy default location"
		}
	}
	if st, err := os.Stat(info.Dir); err == nil && st.IsDir() {
		info.Exists = true
	}
	return info
}

// defaultAppDataDir mirrors caddy.AppDataDir().
func defaultAppDataDir() string {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "caddy")
	}
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("AppData"); d != "" {
			return filepath.Join(d, "Caddy")
		}
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Caddy")
	case "plan9":
		return filepath.Join(home, "lib", "caddy")
	case "android":
		return filepath.Join(home, "caddy")
	}
	return filepath.Join(home, ".local", "share", "caddy")
}

var safeSeg = regexp.MustCompile(`^[A-Za-z0-9._*@+-]+$`)

// paths returns the files of a certificate, validating the id against path traversal.
// CertPath returns the certificate file of a stored certificate.
func CertPath(storage, id string) (string, error) {
	_, crt, _, _, err := paths(storage, id)
	return crt, err
}

func paths(storage, id string) (dir, crt, key, meta string, err error) {
	parts := strings.Split(id, "/")
	if strings.Contains(id, "..") || len(parts) != 2 || !safeSeg.MatchString(parts[0]) || !safeSeg.MatchString(parts[1]) ||
		parts[0] == "." || parts[0] == ".." || parts[1] == "." || parts[1] == ".." {
		return "", "", "", "", fmt.Errorf("invalid certificate id")
	}
	dir = filepath.Join(storage, "certificates", parts[0], parts[1])
	return dir, filepath.Join(dir, parts[1]+".crt"), filepath.Join(dir, parts[1]+".key"), filepath.Join(dir, parts[1]+".json"), nil
}

// List returns every certificate under <storage>/certificates.
func List(storage string) ([]Certificate, error) {
	root := filepath.Join(storage, "certificates")
	issuers, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return []Certificate{}, nil
		}
		return nil, err
	}
	out := []Certificate{}
	for _, iss := range issuers {
		if !iss.IsDir() {
			continue
		}
		names, err := os.ReadDir(filepath.Join(root, iss.Name()))
		if err != nil {
			continue
		}
		for _, n := range names {
			if !n.IsDir() {
				continue
			}
			c, err := Load(storage, iss.Name()+"/"+n.Name())
			if err != nil {
				continue // not a certificate folder
			}
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Subject != out[j].Subject {
			return out[i].Subject < out[j].Subject
		}
		return out[i].Issuer < out[j].Issuer
	})
	return out, nil
}

// Load parses one certificate.
func Load(storage, id string) (Certificate, error) {
	if strings.Contains(id, "..") {
		return Certificate{}, fmt.Errorf("invalid certificate id")
	}
	_, crt, key, _, err := paths(storage, id)
	if err != nil {
		return Certificate{}, err
	}
	data, err := os.ReadFile(crt)
	if err != nil {
		return Certificate{}, err
	}
	parts := strings.SplitN(id, "/", 2)
	c := Certificate{ID: id, Issuer: parts[0], Name: parts[1]}
	if st, err := os.Stat(crt); err == nil {
		c.Modified = st.ModTime()
	}
	if _, err := os.Stat(key); err == nil {
		c.HasKey = true
	}
	c.Staging = strings.Contains(c.Issuer, "staging")
	c.Internal = c.Issuer == "local"
	c.IssuerName = issuerLabel(c.Issuer)

	var certsInChain []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if x, err := x509.ParseCertificate(block.Bytes); err == nil {
			certsInChain = append(certsInChain, x)
		}
	}
	if len(certsInChain) == 0 {
		c.Error = "no certificate found in file"
		c.Subject = strings.Replace(c.Name, "wildcard_", "*", 1)
		return c, nil
	}
	leaf := certsInChain[0]
	c.ChainLength = len(certsInChain)
	c.Subject = leaf.Subject.CommonName
	c.Names = append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		c.Names = append(c.Names, ip.String())
	}
	if c.Subject == "" && len(c.Names) > 0 {
		c.Subject = c.Names[0]
	}
	for _, n := range c.Names {
		if strings.HasPrefix(n, "*.") {
			c.Wildcard = true
		}
	}
	if leaf.Issuer.CommonName != "" || len(leaf.Issuer.Organization) > 0 {
		org := strings.Join(leaf.Issuer.Organization, ", ")
		switch {
		case org != "" && leaf.Issuer.CommonName != "":
			c.IssuerName = fmt.Sprintf("%s (%s)", org, leaf.Issuer.CommonName)
		case org != "":
			c.IssuerName = org
		default:
			c.IssuerName = leaf.Issuer.CommonName
		}
	}
	c.NotBefore, c.NotAfter = leaf.NotBefore, leaf.NotAfter
	c.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	switch {
	case time.Now().After(leaf.NotAfter):
		c.Status = "expired"
	case time.Until(leaf.NotAfter) < lifetime/3:
		c.Status = "expiring" // Caddy renews in the last third of the lifetime
	default:
		c.Status = "valid"
	}
	c.Serial = strings.ToUpper(leaf.SerialNumber.Text(16))
	sum := sha256.Sum256(leaf.Raw)
	c.Fingerprint = strings.ToUpper(hex.EncodeToString(sum[:]))
	switch k := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		c.KeyType = fmt.Sprintf("ECDSA P-%d", k.Curve.Params().BitSize)
	case *rsa.PublicKey:
		c.KeyType = fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		c.KeyType = "Ed25519"
	default:
		c.KeyType = leaf.PublicKeyAlgorithm.String()
	}
	return c, nil
}

func issuerLabel(folder string) string {
	switch {
	case strings.Contains(folder, "letsencrypt") && strings.Contains(folder, "staging"):
		return "Let's Encrypt (staging)"
	case strings.Contains(folder, "letsencrypt"):
		return "Let's Encrypt"
	case strings.Contains(folder, "zerossl"):
		return "ZeroSSL"
	case folder == "local":
		return "Caddy local CA"
	}
	return folder
}

// Files returns the PEM certificate chain and (if present) private key of a certificate.
func Files(storage, id string) (certPEM, keyPEM []byte, err error) {
	_, crt, key, _, err := paths(storage, id)
	if err != nil {
		return nil, nil, err
	}
	certPEM, err = os.ReadFile(crt)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, _ = os.ReadFile(key)
	return certPEM, keyPEM, nil
}

// Archive moves a certificate folder to backupRoot/<timestamp>/<issuer>/<name> so that
// Caddy obtains a fresh one; nothing is deleted.
func Archive(storage, id, backupRoot string) (string, error) {
	dir, _, _, _, err := paths(storage, id)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(dir); err != nil {
		return "", err
	}
	parts := strings.SplitN(id, "/", 2)
	dest := filepath.Join(backupRoot, time.Now().Format("20060102-150405"), parts[0], parts[1])
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", err
	}
	if err := os.Rename(dir, dest); err != nil {
		// Different volume: copy then remove.
		if cerr := copyDir(dir, dest); cerr != nil {
			return "", fmt.Errorf("back up certificate: %w", cerr)
		}
		if rerr := os.RemoveAll(dir); rerr != nil {
			return dest, fmt.Errorf("backed up to %s but could not remove the original: %w", dest, rerr)
		}
	}
	return dest, nil
}

func copyDir(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// LocalAuthority describes Caddy's internal CA, if it has been created.
func LocalAuthority(storage string) Authority {
	p := filepath.Join(storage, "pki", "authorities", "local", "root.crt")
	a := Authority{RootPath: p}
	data, err := os.ReadFile(p)
	if err != nil {
		return a
	}
	if block, _ := pem.Decode(data); block != nil {
		if x, err := x509.ParseCertificate(block.Bytes); err == nil {
			a.Subject = x.Subject.CommonName
			a.NotAfter = x.NotAfter
			a.Available = true
		}
	}
	return a
}

// LocalRootPEM returns the internal CA root certificate.
func LocalRootPEM(storage string) ([]byte, error) {
	return os.ReadFile(filepath.Join(storage, "pki", "authorities", "local", "root.crt"))
}

// Covers reports whether certificate name (possibly *.domain) covers hostname.
func Covers(name, hostname string) bool {
	name, hostname = strings.ToLower(name), strings.ToLower(hostname)
	if name == hostname {
		return true
	}
	if strings.HasPrefix(name, "*.") {
		dot := strings.Index(hostname, ".")
		return dot > 0 && hostname[dot+1:] == name[2:]
	}
	return false
}
