package handlers

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/certs"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

func (h *Handler) certStorage() certs.StorageInfo {
	gs, _ := h.db.GetGlobalSettings()
	dir := h.generator.StoragePath(gs)
	info := certs.StorageInfo{Dir: dir, Source: "data directory"}
	if gs != nil && strings.TrimSpace(gs.StorageDir) != "" {
		info.Source = "global settings"
	}
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		info.Exists = true
	}
	return info
}

func isAdminReq(r *http.Request) bool {
	s := middleware.GetUserFromContext(r)
	return s != nil && s.Role == "admin"
}

type certHostRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type certView struct {
	certs.Certificate
	Hosts []certHostRef `json:"hosts"`
}

type wildcardView struct {
	models.WildcardCert
	DNSProviderName string        `json:"dns_provider_name"` // "" = the default provider
	DNSProviderType string        `json:"dns_provider_type"` // provider module used ("" = none)
	Hosts           []certHostRef `json:"hosts"`             // hosts whose hostnames this certificate covers
	CertID          string        `json:"cert_id,omitempty"`
	Expires         string        `json:"expires,omitempty"`
	Status          string        `json:"status"` // issued, pending, needs_dns, needs_acme, disabled
}

func hostRefsCovered(hosts []models.Host, names []string) []certHostRef {
	refs := []certHostRef{}
	for _, host := range hosts {
		if host.Type == "l4" {
			continue
		}
	outer:
		for _, hn := range models.SplitList(host.Hostnames) {
			hn = strings.TrimPrefix(strings.TrimPrefix(hn, "https://"), "http://")
			if i := strings.IndexAny(hn, ":/"); i >= 0 {
				hn = hn[:i]
			}
			for _, n := range names {
				if certs.Covers(n, hn) {
					refs = append(refs, certHostRef{ID: host.ID, Name: host.Name})
					break outer
				}
			}
		}
	}
	return refs
}

// handleListCerts returns the certificates in Caddy's storage, the hosts using each,
// Caddy's local CA and the configured wildcard certificates.
func (h *Handler) handleListCerts(w http.ResponseWriter, r *http.Request) {
	storage := h.certStorage()
	list, err := certs.List(storage.Dir)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	hosts := h.visibleHosts(r)
	admin := isAdminReq(r)
	views := []certView{}
	for _, c := range list {
		names := c.Names
		if len(names) == 0 {
			names = []string{c.Subject}
		}
		refs := hostRefsCovered(hosts, names)
		if !admin && len(refs) == 0 {
			continue // non-admins only see certificates of hosts they can see
		}
		views = append(views, certView{Certificate: c, Hosts: refs})
	}

	tc, _ := h.db.GetTLSConfig()
	wcs, _ := h.db.ListWildcardCerts()
	wviews := []wildcardView{}
	for _, wc := range wcs {
		prov, pname := h.dnsProviderFor(wc, tc)
		dnsReady := prov != ""
		v := wildcardView{WildcardCert: wc, Hosts: hostRefsCovered(hosts, []string{"*." + wc.Domain}), DNSProviderName: pname, DNSProviderType: prov}
		switch {
		case !wc.Enabled:
			v.Status = "disabled"
		case !dnsReady:
			v.Status = "needs_dns"
		case !tc.PublicACME():
			v.Status = "needs_acme"
		default:
			v.Status = "pending"
		}
		for _, c := range list {
			for _, n := range c.Names {
				if strings.EqualFold(n, "*."+wc.Domain) && (v.CertID == "" || c.Issuer != "local") {
					v.CertID, v.Expires = c.ID, c.NotAfter.Format("2006-01-02")
					if wc.Enabled && dnsReady {
						v.Status = "issued"
					}
				}
			}
		}
		wviews = append(wviews, v)
	}

	resp := map[string]interface{}{
		"storage":      storage,
		"certificates": views,
		"authority":    certs.LocalAuthority(storage.Dir),
		"wildcards":    wviews,
		"dns_provider": func() string {
			if tc != nil {
				return tc.DNSProvider
			}
			return ""
		}(),
		"can_export_keys": admin,
		"storage_dir_setting": func() string {
			if gs, err := h.db.GetGlobalSettings(); err == nil && gs != nil {
				return gs.StorageDir
			}
			return ""
		}(),
	}
	middleware.JSONResponse(w, http.StatusOK, resp)
}

func (h *Handler) certVisible(r *http.Request, c certs.Certificate) bool {
	if isAdminReq(r) {
		return true
	}
	names := c.Names
	if len(names) == 0 {
		names = []string{c.Subject}
	}
	return len(hostRefsCovered(h.visibleHosts(r), names)) > 0
}

// handleDownloadCert exports a certificate: part=cert (chain), key or pem (chain + key).
// Private keys are admin-only.
func (h *Handler) handleDownloadCert(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	part := r.URL.Query().Get("part")
	storage := h.certStorage()
	c, err := certs.Load(storage.Dir, id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "certificate not found")
		return
	}
	if !h.certVisible(r, c) {
		middleware.ErrorResponse(w, http.StatusForbidden, "forbidden")
		return
	}
	crt, key, err := certs.Files(storage.Dir, id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, err.Error())
		return
	}
	base := strings.ReplaceAll(strings.ReplaceAll(c.Name, "wildcard_", "wildcard"), "*", "wildcard")
	switch part {
	case "", "cert":
		sendDownload(w, base+".crt", "application/x-pem-file", crt)
	case "key", "pem":
		if !isAdminReq(r) {
			middleware.ErrorResponse(w, http.StatusForbidden, "only admins can export private keys")
			return
		}
		if len(key) == 0 {
			middleware.ErrorResponse(w, http.StatusNotFound, "this certificate has no private key in storage")
			return
		}
		h.auditLog(r, "cert_export_key", fmt.Sprintf("Exported private key of %s (%s)", c.Subject, c.ID))
		if part == "key" {
			sendDownload(w, base+".key", "application/x-pem-file", key)
			return
		}
		bundle := append(append(append([]byte{}, crt...), '\n'), key...)
		sendDownload(w, base+".pem", "application/x-pem-file", bundle)
	default:
		middleware.ErrorResponse(w, http.StatusBadRequest, "part must be cert, key or pem")
	}
}

// handleRenewCert moves a certificate out of Caddy's storage (into <data>/cert-backups)
// and restarts Caddy so that it obtains a new one.
func (h *Handler) handleRenewCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string `json:"id"`
		Restart *bool  `json:"restart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	storage := h.certStorage()
	c, err := certs.Load(storage.Dir, req.ID)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "certificate not found")
		return
	}
	dest, err := certs.Archive(storage.Dir, req.ID, filepath.Join(h.dataDir, "cert-backups"))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "cert_renew", fmt.Sprintf("Removed %s (%s) from Caddy storage for re-issue; backup in %s", c.Subject, c.ID, dest))
	restarted := false
	if (req.Restart == nil || *req.Restart) && h.supervisor.Status().Running {
		// Caddy keeps certificates in memory across reloads, so a restart is needed.
		_ = h.supervisor.Stop()
		if err := h.supervisor.Start(); err != nil {
			middleware.JSONResponse(w, http.StatusInternalServerError, map[string]string{
				"error": "certificate removed (backup in " + dest + ") but Caddy failed to start again: " + err.Error()})
			return
		}
		restarted = true
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"backup": dest, "restarted": restarted})
}

// handleDeleteCert removes a certificate from Caddy's storage (DELETE /api/certs?id=).
// It is moved to <data>/cert-backups rather than destroyed. A host that still uses it gets
// a new one from Caddy after the next restart.
func (h *Handler) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	storage := h.certStorage()
	c, err := certs.Load(storage.Dir, id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "certificate not found")
		return
	}
	dest, err := certs.Archive(storage.Dir, id, filepath.Join(h.dataDir, "cert-backups"))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "cert_delete", fmt.Sprintf("Deleted %s (%s) from Caddy storage; backup in %s", c.Subject, c.ID, dest))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted", "backup": dest})
}

func (h *Handler) handleDownloadCARoot(w http.ResponseWriter, r *http.Request) {
	data, err := certs.LocalRootPEM(h.certStorage().Dir)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "Caddy's local CA has not been created yet (it is created the first time a host uses internal TLS)")
		return
	}
	sendDownload(w, "caddy-local-root.crt", "application/x-x509-ca-cert", data)
}

// ========== Wildcard certificates ==========

func (h *Handler) handleListWildcards(w http.ResponseWriter, r *http.Request) {
	list, err := h.db.ListWildcardCerts()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []models.WildcardCert{}
	}
	middleware.JSONResponse(w, http.StatusOK, list)
}

func (h *Handler) handleCreateWildcard(w http.ResponseWriter, r *http.Request) {
	var wc models.WildcardCert
	wc.Enabled = true
	if err := decodeJSON(r, &wc); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	d, err := caddyfile.NormalizeWildcardDomain(wc.Domain)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	wc.Domain = d
	wc.Notes = strings.TrimSpace(wc.Notes)
	if !h.dnsProviderExists(wc.DNSProviderID) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "unknown DNS provider")
		return
	}
	id, err := h.db.CreateWildcardCert(&wc)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			middleware.ErrorResponse(w, http.StatusConflict, "a wildcard certificate for *."+d+" already exists")
			return
		}
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	wc.ID = id
	h.auditLog(r, "wildcard_create", "Added wildcard certificate *."+d)
	middleware.JSONResponse(w, http.StatusCreated, wc)
}

func (h *Handler) handleUpdateWildcard(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	var wc models.WildcardCert
	if list, err := h.db.ListWildcardCerts(); err == nil {
		for _, x := range list {
			if x.ID == id {
				wc = x // fields the client leaves out keep their values
			}
		}
	}
	if err := decodeJSON(r, &wc); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	wc.ID = id
	wc.Notes = strings.TrimSpace(wc.Notes)
	if !h.dnsProviderExists(wc.DNSProviderID) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "unknown DNS provider")
		return
	}
	if err := h.db.UpdateWildcardCert(&wc); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "wildcard_update", fmt.Sprintf("Updated wildcard certificate %d (enabled: %v)", id, wc.Enabled))
	middleware.JSONResponse(w, http.StatusOK, wc)
}

func (h *Handler) handleDeleteWildcard(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	domain := ""
	if list, err := h.db.ListWildcardCerts(); err == nil {
		for _, wc := range list {
			if wc.ID == id {
				domain = wc.Domain
			}
		}
	}
	if err := h.db.DeleteWildcardCert(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "wildcard_delete", fmt.Sprintf("Removed wildcard certificate %d", id))
	// ?certificate=1 also moves the issued *.domain certificate out of storage (admins only).
	if r.URL.Query().Get("certificate") == "1" && domain != "" && isAdminReq(r) {
		storage := h.certStorage()
		list, _ := certs.List(storage.Dir)
		for _, c := range list {
			for _, n := range c.Names {
				if strings.EqualFold(n, "*."+domain) {
					if dest, err := certs.Archive(storage.Dir, c.ID, filepath.Join(h.dataDir, "cert-backups")); err == nil {
						h.auditLog(r, "cert_delete", fmt.Sprintf("Deleted %s (%s) from Caddy storage; backup in %s", c.Subject, c.ID, dest))
					}
					break
				}
			}
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}
