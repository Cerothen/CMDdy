package handlers

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Imported certificates: PEM certificate (with its chain) and private key, pasted or
// uploaded. They are written to <data>/custom-certs/<id>/ for Caddy to read, and hosts
// with the certificate source "Custom certificate" pick one from the list.

const maxCertUpload = 256 << 10

type customCertView struct {
	models.CustomCert
	Status string        `json:"status"` // valid, expiring, expired
	Hosts  []certHostRef `json:"hosts"`
}

func (h *Handler) customCertDir() string { return filepath.Join(h.dataDir, "custom-certs") }

// hostsUsingCert lists the hosts whose custom certificate is this file.
func hostsUsingCert(hosts []models.Host, certFile string) []certHostRef {
	refs := []certHostRef{}
	for _, ho := range hosts {
		if ho.TLSMode == "custom" && ho.TLSCertFile != "" && filepath.Clean(ho.TLSCertFile) == filepath.Clean(certFile) {
			refs = append(refs, certHostRef{ID: ho.ID, Name: ho.Name})
		}
	}
	return refs
}

func customCertStatus(c models.CustomCert, now time.Time) string {
	switch left := c.NotAfter.Sub(now); {
	case left <= 0:
		return "expired"
	case left <= 30*24*time.Hour:
		return "expiring"
	}
	return "valid"
}

func (h *Handler) handleListCustomCerts(w http.ResponseWriter, r *http.Request) {
	list, err := h.db.ListCustomCerts()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	hosts, _ := h.db.ListHosts()
	now := time.Now()
	out := make([]customCertView, 0, len(list))
	for _, c := range list {
		out = append(out, customCertView{CustomCert: c, Status: customCertStatus(c, now), Hosts: hostsUsingCert(hosts, c.CertFile)})
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

// parseCertPair checks a PEM certificate chain and private key that belong together.
func parseCertPair(certPEM, keyPEM string) (*x509.Certificate, error) {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return nil, fmt.Errorf("paste or upload both the certificate and its private key")
	}
	if blk, _ := pem.Decode([]byte(certPEM)); blk == nil {
		return nil, fmt.Errorf("the certificate is not PEM text (-----BEGIN CERTIFICATE-----). Convert DER or PKCS#12 (.pfx/.p12) files to PEM first")
	}
	if blk, _ := pem.Decode([]byte(keyPEM)); blk == nil {
		return nil, fmt.Errorf("the private key is not PEM text (-----BEGIN PRIVATE KEY-----). Convert it to PEM first")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("the certificate and key don't form a valid pair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("invalid certificate: %v", err)
	}
	return leaf, nil
}

func (h *Handler) handleImportCustomCert(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCertUpload)
	var in struct {
		Name string `json:"name"`
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if err := decodeJSON(r, &in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body (certificate and key together must be under 256 KB)")
		return
	}
	leaf, err := parseCertPair(in.Cert, in.Key)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = leaf.Subject.CommonName
	}
	if in.Name == "" && len(leaf.DNSNames) > 0 {
		in.Name = leaf.DNSNames[0]
	}
	if err := singleLine("Name", in.Name); err != nil || len(in.Name) > 120 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid name")
		return
	}
	c := models.CustomCert{Name: in.Name, Subject: leaf.Subject.CommonName, Names: append([]string{}, leaf.DNSNames...),
		Issuer: leaf.Issuer.CommonName, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	for _, ip := range leaf.IPAddresses {
		c.Names = append(c.Names, ip.String())
	}
	id, err := h.db.CreateCustomCert(&c)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	dir := filepath.Join(h.customCertDir(), strconv.FormatInt(id, 10))
	c.ID, c.CertFile, c.KeyFile = id, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	werr := os.MkdirAll(dir, 0o700)
	if werr == nil {
		werr = os.WriteFile(c.CertFile, []byte(strings.TrimSpace(in.Cert)+"\n"), 0o600)
	}
	if werr == nil {
		werr = os.WriteFile(c.KeyFile, []byte(strings.TrimSpace(in.Key)+"\n"), 0o600)
	}
	if werr == nil {
		werr = h.db.SetCustomCertFiles(id, c.CertFile, c.KeyFile)
	}
	if werr != nil {
		_ = h.db.DeleteCustomCert(id)
		_ = os.RemoveAll(dir)
		middleware.ErrorResponse(w, http.StatusInternalServerError, werr.Error())
		return
	}
	h.auditLog(r, "custom_cert_import", fmt.Sprintf("Imported certificate %s (%s, expires %s)", c.Name, c.Subject, c.NotAfter.Format("2006-01-02")))
	middleware.JSONResponse(w, http.StatusCreated, customCertView{CustomCert: c, Status: customCertStatus(c, time.Now()), Hosts: []certHostRef{}})
}

func (h *Handler) handleDeleteCustomCert(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	c, err := h.db.GetCustomCert(id)
	if err != nil || c == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "certificate not found")
		return
	}
	hosts, _ := h.db.ListHosts()
	if used := hostsUsingCert(hosts, c.CertFile); len(used) > 0 {
		names := make([]string, 0, len(used))
		for _, u := range used {
			names = append(names, u.Name)
		}
		middleware.ErrorResponse(w, http.StatusConflict, "still used by "+strings.Join(names, ", ")+": pick another certificate source there first")
		return
	}
	if err := h.db.DeleteCustomCert(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Only remove files inside our own folder.
	if dir := filepath.Dir(c.CertFile); strings.HasPrefix(filepath.Clean(dir), filepath.Clean(h.customCertDir())+string(os.PathSeparator)) {
		_ = os.RemoveAll(dir)
	}
	h.auditLog(r, "custom_cert_delete", "Deleted imported certificate "+c.Name)
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// importedCerts lists imported certificates for the expiry notifications, with the
// hosts using each (none is fine: an unused certificate still warns).
func (h *Handler) importedCerts() []certInUse {
	list, err := h.db.ListCustomCerts()
	if err != nil {
		return nil
	}
	hosts, _ := h.db.ListHosts()
	out := []certInUse{}
	for _, c := range list {
		x := readCertFile(c.CertFile)
		if x == nil {
			continue
		}
		e := certInUse{Hostnames: c.Names, Cert: x, Source: "imported", File: c.CertFile, Imported: c.Name}
		for _, ref := range hostsUsingCert(hosts, c.CertFile) {
			e.Hosts = append(e.Hosts, ref.Name)
		}
		out = append(out, e)
	}
	return out
}
