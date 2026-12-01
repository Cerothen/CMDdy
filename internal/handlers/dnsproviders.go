package handlers

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// dnsProviderView is a configured DNS-01 provider with secrets masked.
type dnsProviderView struct {
	models.DNSProviderConfig
	Default   bool     `json:"default"`
	Wildcards []string `json:"wildcards"` // *.domain certificates that use it
}

func (h *Handler) handleListDNSProviders(w http.ResponseWriter, r *http.Request) {
	list, err := h.db.ListDNSProviderConfigs()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	tc, _ := h.db.GetTLSConfig()
	wcs, _ := h.db.ListWildcardCerts()
	out := make([]dnsProviderView, 0, len(list))
	for _, p := range list {
		v := dnsProviderView{DNSProviderConfig: p, Wildcards: []string{}}
		v.Credentials = maskTLS(models.TLSConfig{DNSCredentials: p.Credentials}).DNSCredentials
		v.Default = tc != nil && tc.DNSProviderID == p.ID
		for _, wc := range wcs {
			if wc.DNSProviderID == p.ID || (wc.DNSProviderID == 0 && v.Default) {
				v.Wildcards = append(v.Wildcards, "*."+wc.Domain)
			}
		}
		out = append(out, v)
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

// readDNSProvider decodes and validates a provider; old (may be nil) supplies masked secrets.
func readDNSProvider(r *http.Request, old *models.DNSProviderConfig) (*models.DNSProviderConfig, error) {
	var p models.DNSProviderConfig
	if err := decodeJSON(r, &p); err != nil {
		return nil, fmt.Errorf("invalid request body")
	}
	p.Name = strings.TrimSpace(p.Name)
	p.Provider = strings.TrimSpace(strings.ToLower(p.Provider))
	if p.Provider == "" || !dnsNameRe.MatchString(p.Provider) {
		return nil, fmt.Errorf("pick a DNS provider")
	}
	if p.Name == "" {
		p.Name = p.Provider
		if c, ok := models.DNSProviderByID(p.Provider); ok {
			p.Name = c.Name
		}
	}
	if err := singleLine("Name", p.Name); err != nil {
		return nil, err
	}
	if len(p.Name) > 80 {
		return nil, fmt.Errorf("name is too long")
	}
	prev := ""
	if old != nil && old.Provider == p.Provider {
		prev = old.Credentials
	}
	creds, err := cleanDNSCredentials(p.Credentials, prev)
	if err != nil {
		return nil, err
	}
	p.Credentials = creds
	return &p, nil
}

func (h *Handler) handleCreateDNSProvider(w http.ResponseWriter, r *http.Request) {
	p, err := readDNSProvider(r, nil)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := h.db.CreateDNSProviderConfig(p)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.ID = id
	// The first provider becomes the default.
	if tc, err := h.db.GetTLSConfig(); err == nil && tc.DNSProviderID == 0 && strings.TrimSpace(tc.DNSProvider) == "" {
		_ = h.db.SetDefaultDNSProvider(id)
	}
	h.auditLog(r, "dns_provider_create", fmt.Sprintf("Added DNS-01 provider %s (%s)", p.Name, p.Provider))
	p.Credentials = maskTLS(models.TLSConfig{DNSCredentials: p.Credentials}).DNSCredentials
	middleware.JSONResponse(w, http.StatusCreated, p)
}

func (h *Handler) handleUpdateDNSProvider(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	old, err := h.db.GetDNSProviderConfig(id)
	if err != nil || old == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "DNS provider not found")
		return
	}
	p, err := readDNSProvider(r, old)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	p.ID = id
	if err := h.db.UpdateDNSProviderConfig(p); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "dns_provider_update", fmt.Sprintf("Updated DNS-01 provider %s (%s)", p.Name, p.Provider))
	p.Credentials = maskTLS(models.TLSConfig{DNSCredentials: p.Credentials}).DNSCredentials
	middleware.JSONResponse(w, http.StatusOK, p)
}

func (h *Handler) handleDeleteDNSProvider(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	old, err := h.db.GetDNSProviderConfig(id)
	if err != nil || old == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "DNS provider not found")
		return
	}
	if err := h.db.DeleteDNSProviderConfig(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "dns_provider_delete", fmt.Sprintf("Removed DNS-01 provider %s (%s)", old.Name, old.Provider))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// dnsProviderFor returns the provider type a wildcard uses ("" = none) and, when it picked
// its own, that provider's name.
func (h *Handler) dnsProviderFor(wc models.WildcardCert, tc *models.TLSConfig) (provider, name string) {
	if wc.DNSProviderID > 0 {
		if p, err := h.db.GetDNSProviderConfig(wc.DNSProviderID); err == nil && p != nil {
			return p.Provider, p.Name
		}
	}
	if tc != nil {
		return strings.TrimSpace(tc.DNSProvider), ""
	}
	return "", ""
}

// dnsProviderExists reports whether id is 0 (the default) or a configured provider.
func (h *Handler) dnsProviderExists(id int64) bool {
	if id == 0 {
		return true
	}
	p, err := h.db.GetDNSProviderConfig(id)
	return err == nil && p != nil
}
