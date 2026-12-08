package handlers

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/certs"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
)

// The certificate watcher keeps every certificate in use current in Caddy and warns
// when one is close to expiring and is not being renewed:
//   - Certificates Caddy obtains (Let's Encrypt, ZeroSSL, wildcards over DNS-01, the
//     local CA) are renewed by Caddy itself. The watcher compares what Caddy actually
//     serves with the newest certificate in storage and reloads Caddy if it still serves
//     an older one.
//   - Certificate files set on a host (TLS source "custom") are not renewed by Caddy.
//     When the files change, Caddy is reloaded so it serves the new certificate.
//   - A certificate in use that is close to expiring (past the point where Caddy would
//     have renewed it, or a custom file nobody replaced) sends a notification.

// certInUse is one certificate a host uses.
type certInUse struct {
	Hostnames  []string
	Hosts      []string
	Cert       *x509.Certificate
	Source     string // "served", "storage" or "file"
	File       string // custom certificate file
	AutoRenews bool   // Caddy renews it (ACME or local CA)
	Imported   string // name of an imported certificate (custom-certs)
}

type certWatch struct {
	mu       sync.Mutex
	fileMods map[string]time.Time // custom certificate files and their last modification time
	lastSeen []certInUse
	missing  []certInUse // hostnames in use with no certificate yet (Cert is nil)
	lastRun  time.Time
}

func (h *Handler) runCertExpiryChecks(stop <-chan struct{}) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		h.checkCertificates()
		t.Reset(10 * time.Minute)
	}
}

// expiryThreshold is how close to expiry a certificate may get before something is
// wrong: Caddy renews when its renewal window is left (a third of the lifetime by
// default, see TLSConfig.RenewalWindowRatio), so warn at 60% of that window: a fifth
// by default (and never later than the configured number of days for long ones).
func expiryThreshold(c *x509.Certificate, certDays int, ratio ...float64) time.Duration {
	life := c.NotAfter.Sub(c.NotBefore)
	t := life / 5
	if len(ratio) > 0 && ratio[0] > 0 && ratio[0] < 1 && math.Abs(ratio[0]-1.0/3) > 1e-9 {
		t = time.Duration(float64(life) * ratio[0] * 0.6)
	}
	if d := time.Duration(certDays) * 24 * time.Hour; d > 0 && d < t {
		t = d
	}
	if t < time.Hour {
		t = time.Hour
	}
	return t
}

// inUseHostnames lists the enabled HTTPS hostnames, with the host names that use them.
func (h *Handler) inUseHostnames() (map[string][]string, map[string]models.Host) {
	names := map[string][]string{}
	custom := map[string]models.Host{}
	hosts, err := h.db.ListHosts()
	if err != nil {
		return names, custom
	}
	for _, ho := range hosts {
		if !ho.Enabled || ho.Type == "l4" || ho.TLSMode == "off" || (!ho.Port443 && strings.TrimSpace(ho.CustomPorts) == "") {
			continue
		}
		if ho.TLSMode == "custom" && ho.TLSCertFile != "" {
			custom[ho.TLSCertFile] = ho
		}
		for _, n := range splitHostnames(ho.Hostnames) {
			n = strings.ToLower(strings.TrimSpace(n))
			if i := strings.Index(n, "://"); i >= 0 {
				n = n[i+3:]
			}
			if hn, _, err := net.SplitHostPort(n); err == nil {
				n = hn
			}
			if n == "" || net.ParseIP(n) != nil || n == "localhost" {
				continue
			}
			names[n] = append(names[n], ho.Name)
		}
	}
	return names, custom
}

// servedCert asks the local Caddy which certificate it serves for a hostname.
func (h *Handler) servedCert(hostname string) *x509.Certificate {
	_, sp := h.generator.MainPorts()
	sni := strings.Replace(hostname, "*.", "cmddy-check.", 1)
	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(sp)),
		&tls.Config{ServerName: sni, InsecureSkipVerify: true}) // #nosec G402 -- only reads the served certificate
	if err != nil {
		return nil
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil
	}
	return st.PeerCertificates[0]
}

func readCertFile(p string) *x509.Certificate {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil
		}
		if blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil
			}
			return c
		}
	}
}

func fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

// checkCertificates runs one pass of the watcher.
func (h *Handler) checkCertificates() {
	running := h.supervisor.Status().Running
	names, custom := h.inUseHostnames()
	reload := ""

	// Custom certificate files: reload Caddy when one is replaced.
	h.certw.mu.Lock()
	if h.certw.fileMods == nil {
		h.certw.fileMods = map[string]time.Time{}
	}
	for f := range custom {
		st, err := os.Stat(f)
		if err != nil {
			continue
		}
		if old, ok := h.certw.fileMods[f]; ok && !st.ModTime().Equal(old) && reload == "" {
			reload = "certificate file " + f + " changed"
		}
		h.certw.fileMods[f] = st.ModTime()
	}
	h.certw.mu.Unlock()

	// Newest certificate in storage for each hostname (Caddy obtains and renews these).
	stored, _ := certs.List(h.certStorage().Dir)
	newest := func(name string) *certs.Certificate {
		var best *certs.Certificate
		for i := range stored {
			c := &stored[i]
			if c.Staging && len(stored) > 1 {
				continue
			}
			for _, n := range c.Names {
				if certs.Covers(n, name) && (best == nil || c.NotAfter.After(best.NotAfter)) {
					best = c
				}
			}
		}
		return best
	}

	var seen, missing []certInUse
	byFP := map[string]int{}
	customByName := map[string]string{}
	for f, ho := range custom {
		for _, n := range splitHostnames(ho.Hostnames) {
			customByName[strings.ToLower(n)] = f
		}
	}
	for name, hostList := range names {
		var cert *x509.Certificate
		src := "served"
		if running {
			cert = h.servedCert(name)
		}
		file := customByName[name]
		if cert == nil && file != "" {
			cert, src = readCertFile(file), "file"
		}
		best := newest(name)
		if cert == nil && best != nil {
			if c := readCertFile(storageCertPath(h.certStorage().Dir, best.ID)); c != nil {
				cert, src = c, "storage"
			}
		}
		if cert == nil {
			if file == "" {
				missing = append(missing, certInUse{Hostnames: []string{name}, Hosts: hostList, AutoRenews: true})
			}
			continue
		}
		// Caddy still serves an older certificate than the renewed one in storage.
		if src == "served" && file == "" && best != nil && best.NotAfter.Sub(cert.NotAfter) > time.Hour && reload == "" {
			reload = "Caddy served an older certificate for " + name + " than the renewed one in storage"
		}
		if src == "served" && file != "" {
			if fc := readCertFile(file); fc != nil && !fc.Equal(cert) && fc.NotAfter.After(cert.NotAfter) && reload == "" {
				reload = "the certificate file for " + name + " was replaced"
			}
		}
		fp := fingerprint(cert)
		i, ok := byFP[fp]
		if !ok {
			seen = append(seen, certInUse{Cert: cert, Source: src, File: file, AutoRenews: file == ""})
			i = len(seen) - 1
			byFP[fp] = i
		}
		seen[i].Hostnames = append(seen[i].Hostnames, name)
		seen[i].Hosts = append(seen[i].Hosts, hostList...)
	}
	h.certw.mu.Lock()
	h.certw.lastSeen = seen
	sort.Slice(missing, func(i, j int) bool { return missing[i].Hostnames[0] < missing[j].Hostnames[0] })
	h.certw.missing = missing
	h.certw.lastRun = time.Now()
	h.certw.mu.Unlock()

	if reload != "" && running {
		if err := h.supervisor.Reload(); err != nil {
			log.Printf("certificate watch: reload after %s failed: %v", reload, err)
			_ = h.audit.LogSystem("cert_reload_failed", reload+": "+err.Error())
		} else {
			_ = h.audit.LogSystem("cert_reload", "Reloaded Caddy so it serves the current certificate: "+reload)
		}
	}
	// Imported certificates warn too, whether a host uses them yet or not.
	all := append([]certInUse{}, seen...)
	inSeen := map[string]bool{}
	for _, e := range seen {
		inSeen[fingerprint(e.Cert)] = true
	}
	for _, e := range h.importedCerts() {
		if !inSeen[fingerprint(e.Cert)] {
			all = append(all, e)
		}
	}
	h.notifyCertExpiry(all)
}

func storageCertPath(storage, id string) string {
	crt, err := certs.CertPath(storage, id)
	if err != nil {
		return ""
	}
	return crt
}

// notifyCertExpiry warns about certificates in use that are close to expiring.
func (h *Handler) notifyCertExpiry(seen []certInUse) {
	days := 0
	for _, ch := range h.notifier.Wants(models.NotifyCertExpiry) {
		days = max(days, ch.When.CertDays)
	}
	if days == 0 {
		return
	}
	tc, _ := h.db.GetTLSConfig()
	ratio := tc.RenewRatio()
	now := time.Now()
	for _, e := range seen {
		c := e.Cert
		left := c.NotAfter.Sub(now)
		if left > expiryThreshold(c, days, ratio) {
			continue
		}
		if e.AutoRenews && isLocalCA(c) {
			continue // the local CA renews its own short certificates
		}
		name := strings.Join(e.Hostnames, ", ")
		if name == "" {
			name = e.Imported
		}
		hosts := strings.Join(uniq(e.Hosts), ", ")
		when := c.NotAfter.Local().Format("2006-01-02 15:04")
		bucket := int(left.Hours() / 24)
		if c.NotAfter.Sub(c.NotBefore) < 15*24*time.Hour {
			bucket = int(left.Hours() / 6) // short-lived: repeat more often
		}
		ev := notify.Event{Kind: models.NotifyCertExpiry, Key: "cert:" + fingerprint(c) + ":" + strconv.Itoa(bucket),
			Match: func(w models.NotifyWhen) bool { return left <= expiryThreshold(c, w.CertDays, ratio) }}
		why := "Caddy should already have renewed it, so renewal is failing: check the Caddy log (Logs page) for ACME errors, " +
			"that the hostnames still point at this server (or the DNS-01 credentials are valid), and that Caddy is running."
		if st, ok := h.issuanceFor(e.Hostnames); ok && st.Failing() {
			why += " Caddy's last error: " + st.LastError
		}
		if !e.AutoRenews {
			why = "It is a certificate file set on the host (" + e.File + "), which Caddy cannot renew. Replace the file " +
				"with a renewed certificate: CMDdy reloads Caddy automatically when the file changes."
		}
		if e.Imported != "" {
			why = "It is the imported certificate \"" + e.Imported + "\", which Caddy cannot renew. Import a renewed one " +
				"(Certificates & TLS > Certificates) and pick it in the hosts that use this one."
		}
		if hosts == "" {
			hosts = "none yet"
		}
		if left <= 0 {
			ev.Title = "Certificate expired: " + name
			ev.Message = fmt.Sprintf("The certificate in use for %s (hosts: %s) expired on %s. %s", name, hosts, when, why)
		} else {
			ev.Title = fmt.Sprintf("Certificate expires in %s and is not renewed: %s", humanLeft(left), name)
			ev.Message = fmt.Sprintf("The certificate in use for %s (hosts: %s) expires on %s. %s", name, hosts, when, why)
		}
		h.notifier.Notify(ev)
	}
}

func isLocalCA(c *x509.Certificate) bool {
	return strings.Contains(c.Issuer.CommonName, "Caddy Local Authority")
}

func humanLeft(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	return fmt.Sprintf("%d hours", int(d.Hours()))
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// certInUseView is one certificate in use, for the Certificate Center.
type certInUseView struct {
	Hostnames  []string  `json:"hostnames"`
	Hosts      []string  `json:"hosts"`
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	NotAfter   time.Time `json:"not_after"`
	Lifetime   int       `json:"lifetime_hours"`
	Source     string    `json:"source"`
	File       string    `json:"file,omitempty"`
	AutoRenews bool      `json:"auto_renews"`
	// ok, renew_due (Caddy renews soon), failing, expired, obtaining (no certificate yet,
	// Caddy is trying) or not_issued (no certificate and Caddy failed or gave no sign of trying)
	Status      string    `json:"status"`
	LastError   string    `json:"last_error,omitempty"` // Caddy's last issuance error, sanitized
	LastErrorAt time.Time `json:"last_error_at,omitempty"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
}

// issuanceGrace is how long a missing certificate counts as "obtaining" after Caddy
// started or last tried, before it is reported as not issued.
const issuanceGrace = 15 * time.Minute

// issuanceFor returns what Caddy last logged for any of the names, the latest first,
// with the error made safe to show.
func (h *Handler) issuanceFor(names []string) (certs.IssuanceState, bool) {
	if h.issuance == nil {
		return certs.IssuanceState{}, false
	}
	var best certs.IssuanceState
	found := false
	for _, n := range names {
		st, ok := h.issuance.Lookup(n)
		if !ok {
			continue
		}
		if !found || st.LastErrorAt.After(best.LastErrorAt) || st.LastAttempt.After(best.LastAttempt) {
			best, found = st, true
		}
	}
	if found && best.LastError != "" {
		best.LastError = certs.SanitizeIssuanceError(best.LastError, h.dnsSecretValues())
	}
	return best, found
}

// dnsSecretValues are the stored DNS provider credentials (of every configured
// provider), removed from errors shown.
func (h *Handler) dnsSecretValues() []string {
	blobs := []string{}
	if tc, err := h.db.GetTLSConfig(); err == nil && tc != nil {
		blobs = append(blobs, tc.DNSCredentials)
	}
	if list, err := h.db.ListDNSProviderConfigs(); err == nil {
		for _, p := range list {
			blobs = append(blobs, p.Credentials)
		}
	}
	out := []string{}
	for _, b := range blobs {
		creds := map[string]string{}
		if strings.TrimSpace(b) == "" || json.Unmarshal([]byte(b), &creds) != nil {
			continue
		}
		for _, v := range creds {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// missingStatus decides between obtaining and not_issued for a name with no certificate.
func missingStatus(st certs.IssuanceState, running bool, startedAt, now time.Time) string {
	if st.Failing() {
		return "not_issued"
	}
	if running && (now.Sub(startedAt) < issuanceGrace || now.Sub(st.LastAttempt) < issuanceGrace) {
		return "obtaining"
	}
	return "not_issued"
}

func (h *Handler) certsInUseView() map[string]any {
	h.certw.mu.Lock()
	seen, missing, at := h.certw.lastSeen, h.certw.missing, h.certw.lastRun
	h.certw.mu.Unlock()
	status := h.supervisor.Status()
	days := h.notifyCertDays()
	out := []certInUseView{}
	tc, _ := h.db.GetTLSConfig()
	ratio := tc.RenewRatio()
	now := time.Now()
	for _, e := range seen {
		c := e.Cert
		v := certInUseView{Hostnames: e.Hostnames, Hosts: uniq(e.Hosts), Subject: c.Subject.CommonName, Issuer: c.Issuer.CommonName,
			NotAfter: c.NotAfter, Lifetime: int(c.NotAfter.Sub(c.NotBefore).Hours()), Source: e.Source, File: e.File, AutoRenews: e.AutoRenews, Status: "ok"}
		left := c.NotAfter.Sub(now)
		switch {
		case left <= 0:
			v.Status = "expired"
		case left <= expiryThreshold(c, days, ratio) && !(e.AutoRenews && isLocalCA(c)):
			v.Status = "failing"
		case e.AutoRenews && left <= time.Duration(float64(c.NotAfter.Sub(c.NotBefore))*ratio):
			v.Status = "renew_due"
		}
		if v.Status != "ok" && e.AutoRenews {
			if st, ok := h.issuanceFor(e.Hostnames); ok && st.Failing() {
				v.LastError, v.LastErrorAt = st.LastError, st.LastErrorAt
			}
		}
		out = append(out, v)
	}
	for _, e := range missing {
		st, _ := h.issuanceFor(e.Hostnames)
		v := certInUseView{Hostnames: e.Hostnames, Hosts: uniq(e.Hosts), AutoRenews: true, Source: "none",
			Status: missingStatus(st, status.Running, status.StartedAt, now), LastAttempt: st.LastAttempt}
		if st.Failing() {
			v.LastError, v.LastErrorAt = st.LastError, st.LastErrorAt
		}
		out = append(out, v)
	}
	return map[string]any{"certs": out, "checked_at": at}
}

// certsInUseFor limits the list to certificates of hosts the user may see.
func (h *Handler) certsInUseFor(r *http.Request) map[string]any {
	v := h.certsInUseView()
	if h.isAdminReq(r) {
		return v
	}
	visible := map[string]bool{}
	if hosts, err := h.db.ListHosts(); err == nil {
		for i := range hosts {
			if h.canViewHost(r, &hosts[i]) {
				visible[hosts[i].Name] = true
			}
		}
	}
	var out []certInUseView
	for _, c := range v["certs"].([]certInUseView) {
		ok := false
		for _, n := range c.Hosts {
			ok = ok || visible[n]
		}
		if ok {
			c.File = ""
			out = append(out, c)
		}
	}
	if out == nil {
		out = []certInUseView{}
	}
	v["certs"] = out
	return v
}
