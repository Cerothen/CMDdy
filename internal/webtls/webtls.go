// Package webtls serves CMDdy's own web UI over HTTPS.
//
// With no certificate configured, CMDdy makes a small local certificate authority in
// the data directory ("ui-tls/ca.crt") and a server certificate signed by it for this
// machine's names and addresses. Browsers warn until that CA is trusted (download it
// from Global Settings > Web UI). Plain-HTTP requests to the same port get a redirect
// to HTTPS, so existing http:// bookmarks keep working; plain HTTP from the machine
// itself (a local reverse proxy) is still answered directly.
package webtls

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	caValidity     = 10 * 365 * 24 * time.Hour
	leafValidity   = 397 * 24 * time.Hour
	leafRenewAfter = 30 * 24 * time.Hour // renew when less than this is left
)

// Manager hands out the UI certificate and renews it when needed.
type Manager struct {
	dir      string // data/ui-tls (auto mode)
	certFile string // configured certificate (files mode)
	keyFile  string

	mu      sync.Mutex
	cert    *tls.Certificate
	leaf    *x509.Certificate
	modTime time.Time
	names   string
	checked time.Time
}

// NewAuto uses (and creates when missing) the local CA in dataDir/ui-tls.
func NewAuto(dataDir string) (*Manager, error) {
	m := &Manager{dir: filepath.Join(dataDir, "ui-tls")}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return nil, err
	}
	if _, _, err := m.loadOrCreateCA(); err != nil {
		return nil, err
	}
	if _, err := m.getCert(); err != nil {
		return nil, err
	}
	return m, nil
}

// NewFiles serves the given PEM files, reloading them when they change on disk.
func NewFiles(certFile, keyFile string) (*Manager, error) {
	m := &Manager{certFile: certFile, keyFile: keyFile}
	if _, err := m.getCert(); err != nil {
		return nil, err
	}
	return m, nil
}

// Auto reports whether the certificate comes from CMDdy's own CA.
func (m *Manager) Auto() bool { return m.dir != "" }

// CAFile is the local CA certificate path ("" when certificate files are configured).
func (m *Manager) CAFile() string {
	if m.dir == "" {
		return ""
	}
	return filepath.Join(m.dir, "ca.crt")
}

// Info describes the certificate in use, for the settings page.
type Info struct {
	Mode          string    `json:"mode"` // "auto" or "files"
	Subject       string    `json:"subject"`
	Names         []string  `json:"names"`
	NotAfter      time.Time `json:"not_after"`
	CAFingerprint string    `json:"ca_fingerprint,omitempty"` // SHA-256 of the local CA
	CertFile      string    `json:"cert_file,omitempty"`
}

// Info returns details of the certificate in use.
func (m *Manager) Info() Info {
	_, _ = m.getCert()
	m.mu.Lock()
	defer m.mu.Unlock()
	inf := Info{Mode: "files", CertFile: m.certFile}
	if m.Auto() {
		inf.Mode = "auto"
		if b, err := os.ReadFile(m.CAFile()); err == nil {
			if blk, _ := pem.Decode(b); blk != nil {
				sum := sha256.Sum256(blk.Bytes)
				inf.CAFingerprint = colonHex(sum[:])
			}
		}
	}
	if m.leaf != nil {
		inf.Subject = m.leaf.Subject.CommonName
		inf.NotAfter = m.leaf.NotAfter
		inf.Names = append(inf.Names, m.leaf.DNSNames...)
		for _, ip := range m.leaf.IPAddresses {
			inf.Names = append(inf.Names, ip.String())
		}
	}
	return inf
}

func colonHex(b []byte) string {
	s := strings.ToUpper(hex.EncodeToString(b))
	var out []string
	for i := 0; i < len(s); i += 2 {
		out = append(out, s[i:i+2])
	}
	return strings.Join(out, ":")
}

// TLSConfig returns the server TLS configuration (HTTP/1.1, so WebSockets work).
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return m.getCert()
		},
	}
}

func (m *Manager) getCert() (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cert != nil && time.Since(m.checked) < time.Minute {
		return m.cert, nil
	}
	m.checked = time.Now()
	if !m.Auto() {
		st, err := os.Stat(m.certFile)
		if err != nil {
			if m.cert != nil {
				return m.cert, nil
			}
			return nil, err
		}
		if m.cert != nil && st.ModTime().Equal(m.modTime) {
			return m.cert, nil
		}
		c, err := tls.LoadX509KeyPair(m.certFile, m.keyFile)
		if err != nil {
			if m.cert != nil {
				log.Printf("web UI certificate: keeping the current one, the new files failed to load: %v", err)
				return m.cert, nil
			}
			return nil, err
		}
		m.setCert(&c)
		m.modTime = st.ModTime()
		return m.cert, nil
	}
	names := strings.Join(localNames(), ",")
	if m.cert == nil {
		if c, err := tls.LoadX509KeyPair(filepath.Join(m.dir, "server.crt"), filepath.Join(m.dir, "server.key")); err == nil {
			m.setCert(&c)
			if m.leaf != nil {
				m.names = leafNames(m.leaf)
			}
		}
	}
	if m.cert != nil && m.leaf != nil && time.Until(m.leaf.NotAfter) > leafRenewAfter && covers(m.names, names) {
		return m.cert, nil
	}
	c, err := m.issue(strings.Split(names, ","))
	if err != nil {
		if m.cert != nil {
			log.Printf("web UI certificate: renewal failed, keeping the current one: %v", err)
			return m.cert, nil
		}
		return nil, err
	}
	m.setCert(c)
	m.names = names
	log.Printf("web UI certificate issued by the local CA for %s", names)
	return m.cert, nil
}

func (m *Manager) setCert(c *tls.Certificate) {
	m.cert = c
	m.leaf = nil
	if len(c.Certificate) > 0 {
		if l, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
			m.leaf = l
		}
	}
}

func leafNames(l *x509.Certificate) string {
	n := append([]string{}, l.DNSNames...)
	for _, ip := range l.IPAddresses {
		n = append(n, ip.String())
	}
	sort.Strings(n)
	return strings.Join(n, ",")
}

// covers reports whether every name in want is in have.
func covers(have, want string) bool {
	set := map[string]bool{}
	for _, n := range strings.Split(have, ",") {
		set[n] = true
	}
	for _, n := range strings.Split(want, ",") {
		if n != "" && !set[n] {
			return false
		}
	}
	return true
}

// localNames lists this machine's host names and addresses (sorted).
func localNames() []string {
	set := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	if h, err := os.Hostname(); err == nil && h != "" {
		h = strings.ToLower(h)
		set[h] = true
		if i := strings.IndexByte(h, '.'); i > 0 {
			set[h[:i]] = true
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ip := ipn.IP
				if ip.IsLinkLocalUnicast() || ip.IsMulticast() {
					continue
				}
				set[ip.String()] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (m *Manager) loadOrCreateCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	crtPath, keyPath := filepath.Join(m.dir, "ca.crt"), filepath.Join(m.dir, "ca.key")
	if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		ca, err := x509.ParseCertificate(c.Certificate[0])
		key, ok := c.PrivateKey.(*ecdsa.PrivateKey)
		if err == nil && ok && time.Until(ca.NotAfter) > leafValidity {
			return ca, key, nil
		}
		if err == nil && ok {
			// Old CA close to expiry: keep a copy, then make a new one.
			stamp := time.Now().Format("20060102-150405")
			_ = os.Rename(crtPath, crtPath+".old-"+stamp)
			_ = os.Rename(keyPath, keyPath+".old-"+stamp)
		}
	} else if _, statErr := os.Stat(crtPath); statErr == nil {
		return nil, nil, fmt.Errorf("local CA in %s can't be read: %v", m.dir, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "CMDdy Local CA (" + host + ")", Organization: []string{"CMDdy"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	if err := writePair(crtPath, keyPath, der, key); err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(der)
	return ca, key, err
}

func (m *Manager) issue(names []string) (*tls.Certificate, error) {
	ca, caKey, err := m.loadOrCreateCA()
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: "CMDdy web UI (" + host + ")", Organization: []string{"CMDdy"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(leafValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if n != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	crtPath, keyPath := filepath.Join(m.dir, "server.crt"), filepath.Join(m.dir, "server.key")
	if err := writePair(crtPath, keyPath, der, key); err != nil {
		return nil, err
	}
	c, err := tls.LoadX509KeyPair(crtPath, keyPath)
	return &c, err
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	return n.Add(n, big.NewInt(1))
}

func writePair(crtPath, keyPath string, der []byte, key *ecdsa.PrivateKey) error {
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return writeAtomic(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Listen returns a listener on addr that completes TLS for HTTPS clients and answers
// plain-HTTP requests with a redirect to the same URL over HTTPS.
func (m *Manager) Listen(addr string) (net.Listener, error) {
	inner, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return m.Wrap(inner), nil
}

// Wrap adds TLS (and the HTTP-to-HTTPS redirect) to an existing listener.
func (m *Manager) Wrap(inner net.Listener) net.Listener {
	l := &dualListener{Listener: inner, cfg: m.TLSConfig(), conns: make(chan net.Conn), done: make(chan struct{})}
	go l.loop()
	return l
}

type dualListener struct {
	net.Listener
	cfg   *tls.Config
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	err   error
}

func (l *dualListener) loop() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			_ = l.closeWith(err)
			return
		}
		go l.sniff(c)
	}
}

// sniff reads the first byte: 0x16 starts a TLS handshake, anything else is plain HTTP.
func (l *dualListener) sniff(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	b, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return
	}
	pc := &peekedConn{Conn: c, r: br}
	var out net.Conn = pc
	if b[0] == 0x16 {
		out = tls.Server(pc, l.cfg)
	} else if !isLoopback(c.RemoteAddr()) {
		redirectPlain(pc)
		return
	}
	// Plain HTTP from this machine itself (for example Caddy publishing the web UI
	// with reverse_proxy localhost:8443) is still served as before.
	select {
	case l.conns <- out:
	case <-l.done:
		c.Close()
	}
}

func (l *dualListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		if l.err != nil {
			return nil, l.err
		}
		return nil, net.ErrClosed
	}
}

func (l *dualListener) Close() error { return l.closeWith(nil) }

// closeWith closes the listener once. cause (the inner Accept error, if any) is set
// before done is closed, so Accept reads it without a data race.
func (l *dualListener) closeWith(cause error) error {
	var err error
	l.once.Do(func() {
		l.err = cause
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}

func isLoopback(a net.Addr) bool {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP.IsLoopback()
	}
	return false
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) { return p.r.Read(b) }

// redirectPlain answers one plain-HTTP request with a redirect to HTTPS.
func redirectPlain(c *peekedConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(c.r)
	if err != nil {
		return
	}
	host := req.Host
	if host == "" || strings.ContainsAny(host, " \r\n/\\@") {
		host = c.LocalAddr().String()
	}
	target := "https://" + host + req.URL.RequestURI()
	var buf bytes.Buffer
	body := "This is the CMDdy web UI. Use HTTPS: " + target + "\n"
	fmt.Fprintf(&buf, "HTTP/1.1 308 Permanent Redirect\r\nLocation: %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", target, len(body), body)
	_, _ = c.Write(buf.Bytes())
}

func newReader(c net.Conn) *bufio.Reader { return bufio.NewReader(c) }
