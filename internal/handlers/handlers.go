package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

// ========== Forward Auth Handlers ==========

func (h *Handler) handleListForwardAuth(w http.ResponseWriter, r *http.Request) {
	providers, err := h.db.ListForwardAuths()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if providers == nil {
		providers = []models.ForwardAuthProvider{}
	}
	middleware.JSONResponse(w, http.StatusOK, providers)
}

func (h *Handler) handleCreateForwardAuth(w http.ResponseWriter, r *http.Request) {
	fa := models.ForwardAuthProvider{HealthCheck: true}
	if err := json.NewDecoder(r.Body).Decode(&fa); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := normalizeForwardAuth(&fa); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}

	id, err := h.db.CreateForwardAuth(&fa)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}

	fa.ID = id
	h.auditLog(r, "forward_auth_create", fmt.Sprintf("Created forward auth provider: %s", fa.Name))
	middleware.JSONResponse(w, http.StatusCreated, fa)
}

func (h *Handler) handleUpdateForwardAuth(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}

	existing, err := h.db.GetForwardAuth(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "provider not found")
		return
	}
	fa := *existing
	if err := json.NewDecoder(r.Body).Decode(&fa); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := normalizeForwardAuth(&fa); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}

	fa.ID = id
	h.health.Invalidate()
	if err := h.db.UpdateForwardAuth(&fa); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.auditLog(r, "forward_auth_update", fmt.Sprintf("Updated forward auth provider: %s", fa.Name))
	middleware.JSONResponse(w, http.StatusOK, fa)
}

func (h *Handler) handleDeleteForwardAuth(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}

	if err := h.db.DeleteForwardAuth(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.auditLog(r, "forward_auth_delete", fmt.Sprintf("Deleted forward auth provider %d", id))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// normalizeForwardAuth trims and checks a provider.
func normalizeForwardAuth(fa *models.ForwardAuthProvider) error {
	fa.Name = strings.TrimSpace(fa.Name)
	fa.URL = strings.TrimSpace(fa.URL)
	fa.AuthPath = strings.TrimSpace(fa.AuthPath)
	if fa.Name == "" || fa.URL == "" {
		return fmt.Errorf("name and URL are required")
	}
	if !strings.HasPrefix(fa.URL, "http://") && !strings.HasPrefix(fa.URL, "https://") {
		fa.URL = "http://" + fa.URL
	}
	var paths []string
	for _, p := range strings.Fields(strings.ReplaceAll(fa.ProxyPaths, ",", " ")) {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("pass-through paths must start with / (got %q)", p)
		}
		paths = append(paths, p)
	}
	fa.ProxyPaths = strings.Join(paths, "\n")
	fa.TrustHeaders = strings.Join(strings.Fields(strings.ReplaceAll(fa.TrustHeaders, ",", " ")), "\n")
	fa.LoginRedirect = strings.TrimSpace(fa.LoginRedirect)
	if err := caddyfile.CheckSnippet(fa.ExtraConfig); err != nil {
		return fmt.Errorf("extra forward_auth lines: %v", err)
	}
	for name, v := range map[string]string{"URL": fa.URL, "verify path": fa.AuthPath, "redirect": fa.LoginRedirect} {
		if err := singleToken(name, v); err != nil {
			return err
		}
	}
	for _, v := range strings.Split(fa.TrustHeaders+"\n"+fa.ProxyPaths, "\n") {
		if err := singleToken("header or path", v); err != nil {
			return err
		}
	}
	return nil
}

// ========== TLS Config Handlers ==========

func (h *Handler) handleGetTLS(w http.ResponseWriter, r *http.Request) {
	tc, err := h.db.GetTLSConfig()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, maskTLS(*tc))
}

var dnsNameRe = regexp.MustCompile(`^[a-z0-9_]+$`)

func secretCredKey(k string) bool {
	k = strings.ToLower(k)
	for _, w := range []string{"token", "secret", "key", "pass", "credential", "auth"} {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// maskTLS hides DNS provider secrets from API responses (saving the mask keeps them).
func maskTLS(tc models.TLSConfig) models.TLSConfig {
	creds := map[string]string{}
	if json.Unmarshal([]byte(tc.DNSCredentials), &creds) == nil {
		for k, v := range creds {
			if v != "" && secretCredKey(k) {
				creds[k] = secretMask
			}
		}
		b, _ := json.Marshal(creds)
		tc.DNSCredentials = string(b)
	}
	return tc
}

func (h *Handler) handleSaveTLS(w http.ResponseWriter, r *http.Request) {
	var tc models.TLSConfig
	raw, err := io.ReadAll(r.Body)
	if err != nil || json.Unmarshal(raw, &tc) != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tc.AcmeEmail = strings.TrimSpace(tc.AcmeEmail)
	if !jsonHasKey(raw, "acme_profile") {
		if old, err := h.db.GetTLSConfig(); err == nil {
			tc.ACMEProfile = old.ACMEProfile // clients that don't send it keep the saved profile
		}
	}
	if !jsonHasKey(raw, "renewal_window_ratio") {
		if old, err := h.db.GetTLSConfig(); err == nil {
			tc.RenewalWindowRatio = old.RenewalWindowRatio
		}
	}
	if old, err := h.db.GetTLSConfig(); err == nil {
		// Clients that don't send the TLS versions or on-demand settings keep the saved ones.
		if !jsonHasKey(raw, "tls_protocols") {
			tc.TLSProtocols = old.TLSProtocols
		}
		if !jsonHasKey(raw, "on_demand") {
			tc.OnDemand = old.OnDemand
		}
		if !jsonHasKey(raw, "on_demand_interval") {
			tc.OnDemandInterval = old.OnDemandInterval
		}
		if !jsonHasKey(raw, "on_demand_burst") {
			tc.OnDemandBurst = old.OnDemandBurst
		}
		if !jsonHasKey(raw, "resolvers") {
			tc.Resolvers = old.Resolvers
		}
	}
	if tc.Resolvers, err = models.NormalizeResolvers(tc.Resolvers); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if !slices.Contains(models.TLSProtocolOptions, tc.TLSProtocols) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "unknown TLS versions")
		return
	}
	if tc.OnDemandInterval < 0 || tc.OnDemandInterval > 86400 || tc.OnDemandBurst < 0 || tc.OnDemandBurst > 10000 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "on-demand TLS rate limit: interval must be 0 to 86400 seconds and burst 0 to 10000")
		return
	}
	if (tc.OnDemandInterval == 0) != (tc.OnDemandBurst == 0) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "on-demand TLS rate limit needs both an interval and a burst (or neither)")
		return
	}
	if r := tc.RenewalWindowRatio; r != 0 && (r < 0.05 || r > 0.9) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "renewal window must be between 0.05 and 0.9 of a certificate's lifetime (0 = Caddy's default)")
		return
	}
	profileOK := false
	for _, p := range models.ACMEProfiles {
		profileOK = profileOK || tc.ACMEProfile == p
	}
	if !profileOK {
		middleware.ErrorResponse(w, http.StatusBadRequest, "unknown Let's Encrypt profile")
		return
	}
	tc.DNSProvider = strings.TrimSpace(strings.ToLower(tc.DNSProvider))
	for _, f := range []struct{ name, v string }{{"ACME email", tc.AcmeEmail}, {"Certificate authority", tc.CertAuthority}} {
		if err := singleToken(f.name, f.v); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if !jsonHasKey(raw, "dns_provider_id") && !jsonHasKey(raw, "dns_provider") {
		if prev, err := h.db.GetTLSConfig(); err == nil && prev != nil {
			tc.DNSProvider, tc.DNSCredentials, tc.DNSProviderID = prev.DNSProvider, prev.DNSCredentials, prev.DNSProviderID
		}
	} else if jsonHasKey(raw, "dns_provider_id") {
		// The default DNS-01 provider is picked from the configured list.
		tc.DNSProvider, tc.DNSCredentials = "", ""
		if tc.DNSProviderID > 0 {
			p, err := h.db.GetDNSProviderConfig(tc.DNSProviderID)
			if err != nil || p == nil {
				middleware.ErrorResponse(w, http.StatusBadRequest, "unknown DNS provider")
				return
			}
			tc.DNSProvider, tc.DNSCredentials = p.Provider, p.Credentials
		}
	} else {
		// Older clients send the provider and its credentials directly.
		if tc.DNSProvider != "" && !dnsNameRe.MatchString(tc.DNSProvider) {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid DNS provider name")
			return
		}
		old := ""
		if prev, err := h.db.GetTLSConfig(); err == nil && prev != nil {
			old = prev.DNSCredentials
		}
		creds, err := cleanDNSCredentials(tc.DNSCredentials, old)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
		tc.DNSCredentials = creds
		tc.DNSProviderID = 0
	}

	if err := h.db.SaveTLSConfig(&tc); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.auditLog(r, "tls_config_update", fmt.Sprintf("Updated TLS config: email=%s, ca=%s", tc.AcmeEmail, tc.CertAuthority))
	middleware.JSONResponse(w, http.StatusOK, maskTLS(tc))
}

// cleanDNSCredentials validates a JSON object of DNS credentials. A masked value keeps
// the one saved in oldJSON.
func cleanDNSCredentials(credsJSON, oldJSON string) (string, error) {
	creds := map[string]string{}
	if strings.TrimSpace(credsJSON) != "" {
		if err := json.Unmarshal([]byte(credsJSON), &creds); err != nil {
			return "", fmt.Errorf("DNS credentials must be a JSON object of text values")
		}
	}
	old := map[string]string{}
	_ = json.Unmarshal([]byte(oldJSON), &old)
	for k, v := range creds {
		if !dnsNameRe.MatchString(k) {
			return "", fmt.Errorf("invalid DNS credential name %q", k)
		}
		if v == secretMask {
			creds[k] = old[k]
		} else if err := singleLine("DNS credential "+k, v); err != nil {
			return "", err
		}
	}
	b, _ := json.Marshal(creds)
	return string(b), nil
}

// ========== Plugin Handlers ==========

func (h *Handler) handleListPlugins(w http.ResponseWriter, r *http.Request) {
	plugs, err := h.plugins.ListPlugins()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if plugs == nil {
		plugs = []models.CaddyPlugin{}
	}
	middleware.JSONResponse(w, http.StatusOK, plugs)
}

func (h *Handler) handleAddPlugin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ModulePath string `json:"module_path"`
		Version    string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := h.plugins.AddPlugin(req.ModulePath, req.Version); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, plugins.ErrInvalid) {
			code = http.StatusBadRequest
		}
		middleware.ErrorResponse(w, code, err.Error())
		return
	}

	h.auditLog(r, "plugin_add", fmt.Sprintf("Added plugin: %s@%s", req.ModulePath, req.Version))
	middleware.JSONResponse(w, http.StatusCreated, map[string]string{"status": "added"})
}

func (h *Handler) handleDeletePlugin(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}

	if err := h.plugins.RemovePlugin(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.auditLog(r, "plugin_remove", fmt.Sprintf("Removed plugin %d", id))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handleListModules(w http.ResponseWriter, r *http.Request) {
	modules, err := h.plugins.ListModules()
	if err != nil {
		middleware.JSONResponse(w, http.StatusOK, []string{})
		return
	}
	middleware.JSONResponse(w, http.StatusOK, modules)
}

func (h *Handler) handleGeoIPSupport(w http.ResponseWriter, r *http.Request) {
	supported, err := h.plugins.HasGeoIPSupport()
	if err != nil {
		middleware.JSONResponse(w, http.StatusOK, map[string]bool{"supported": false})
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]bool{"supported": supported})
}

// ========== Audit Log Handlers ==========

func (h *Handler) handleListAudit(w http.ResponseWriter, r *http.Request) {
	offset := 0
	limit := 50
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}

	logs, total, err := h.audit.List(offset, limit)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if logs == nil {
		logs = []models.AuditLog{}
	}

	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"logs":   logs,
		"total":  total,
		"offset": offset,
		"limit":  limit,
	})
}

// jsonHasKey reports whether a JSON object has the given top-level key.
func jsonHasKey(raw []byte, key string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	_, ok := m[key]
	return ok
}
