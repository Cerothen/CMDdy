package handlers

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/ddns"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
	"github.com/Cerothen/CMDdy/internal/tunnel"
)

// ddnsTunnel lets IP lookups ask the SSH tunnel's server.
type ddnsTunnel struct{ m *tunnel.Manager }

func (t ddnsTunnel) settings() models.TunnelSettings {
	if t.m == nil || t.m.Settings == nil {
		return models.TunnelSettings{}
	}
	return t.m.Settings()
}
func (t ddnsTunnel) Enabled() bool { return t.settings().Enabled }
func (t ddnsTunnel) Host() string  { return t.settings().Host }
func (t ddnsTunnel) RunRemote(ctx context.Context, cmd string) (string, error) {
	if t.m == nil {
		return "", tunnel.ErrNotConnected
	}
	return t.m.RunRemote(ctx, cmd)
}

// setupDDNS creates the Dynamic DNS engine; IP changes and failed updates are notified.
func (h *Handler) setupDDNS() {
	h.ddns = ddns.New(h.db, ddnsTunnel{h.tunnel})
	h.ddns.OnIPChange = func(c models.DDNSIPChange, res []ddns.UpdateResult) {
		old := c.Old
		if old == "" {
			old = "none"
		}
		msg := fmt.Sprintf("Public IPv%d changed from %s to %s (%s).", c.Family, old, c.New, c.Source)
		var ok, bad []string
		for _, r := range res {
			if r.Error != "" {
				bad = append(bad, r.Name)
			} else {
				ok = append(ok, r.Name)
			}
		}
		if len(ok) > 0 {
			msg += " Updated: " + strings.Join(ok, ", ") + "."
		}
		if len(bad) > 0 {
			msg += " Failed: " + strings.Join(bad, ", ") + "."
		}
		_ = h.audit.LogSystem("ip_changed", msg)
		h.notifier.Notify(notify.Event{Kind: models.NotifyIPChanged, Key: models.NotifyIPChanged + ":" + c.New,
			Title: fmt.Sprintf("Public IP changed to %s", c.New), Message: msg})
	}
	h.ddns.OnUpdate = func(r ddns.UpdateResult) {
		key := models.NotifyDDNSFailed + ":" + r.ID
		if r.Error == "" {
			h.notifier.Forget(key)
			return
		}
		h.notifier.Notify(notify.Event{Kind: models.NotifyDDNSFailed, Key: key, Title: "DDNS update failed: " + r.Name, Message: r.Error})
	}
}

// ddnsFields returns the fields of an updater's method, for masking.
func ddnsFields(u models.DDNSUpdater) []models.DNSField {
	if u.Method != models.DDNSMethodLibdns {
		return ddns.MethodFields[u.Method]
	}
	for _, p := range ddns.LibdnsProviders() {
		if p.ID == u.Provider {
			return p.Fields
		}
	}
	return nil
}

func maskDDNSUpdater(u models.DDNSUpdater) models.DDNSUpdater {
	cfg := make(map[string]string, len(u.Config))
	for k, v := range u.Config {
		cfg[k] = v
	}
	for _, f := range ddnsFields(u) {
		if f.Secret && cfg[f.Key] != "" {
			cfg[f.Key] = secretMask
		}
	}
	u.Config = cfg
	return u
}

func maskDDNSLookup(l models.DDNSLookup) models.DDNSLookup {
	hdr := make(map[string]string, len(l.Headers))
	for k := range l.Headers {
		hdr[k] = secretMask
	}
	l.Headers = hdr
	return l
}

func (h *Handler) handleGetDDNS(w http.ResponseWriter, r *http.Request) {
	st, err := h.db.DDNSSettings()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	lookups, err := h.db.ListDDNSLookups()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	updaters, err := h.db.ListDDNSUpdaters()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range lookups {
		lookups[i] = maskDDNSLookup(lookups[i])
	}
	for i := range updaters {
		updaters[i] = maskDDNSUpdater(updaters[i])
	}
	type certProvider struct {
		ID       int64  `json:"id"`
		Name     string `json:"name"`
		Provider string `json:"provider"`
	}
	certs := []certProvider{}
	if list, err := h.db.ListDNSProviderConfigs(); err == nil {
		for _, p := range list {
			if ddns.HasLibdns(p.Provider) {
				certs = append(certs, certProvider{p.ID, p.Name, p.Provider})
			}
		}
	}
	lres, ures := h.ddns.Results()
	hist, _ := h.db.DDNSIPHistory(50)
	middleware.JSONResponse(w, http.StatusOK, map[string]any{
		"settings": st, "lookups": lookups, "updaters": updaters, "lookup_results": lres, "update_results": ures,
		"providers": ddns.LibdnsProviders(), "method_fields": ddns.MethodFields, "cert_providers": certs,
		"ipv4": h.db.CurrentDDNSIP(4), "ipv6": h.db.CurrentDDNSIP(6), "history": hist,
		"tunnel": h.ddnsTunnelState(), "hostnames": h.hostHostnames(),
	})
}

// hostHostnames lists the hostnames of the web hosts and the names of the wildcard
// certificates (for record pickers), with what they belong to.
func (h *Handler) hostHostnames() []map[string]string {
	out := []map[string]string{}
	hosts, err := h.db.ListHosts()
	if err != nil {
		return out
	}
	seen := map[string]bool{}
	for _, ho := range hosts {
		if ho.Type == "l4" {
			continue
		}
		for _, n := range splitHostnames(ho.Hostnames) {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			if i := strings.Index(n, "://"); i >= 0 {
				n = n[i+3:]
			}
			if i := strings.IndexAny(n, ":/"); i >= 0 {
				n = n[:i]
			}
			if n == "" || seen[n] || net.ParseIP(n) != nil || !strings.Contains(n, ".") {
				continue
			}
			seen[n] = true
			out = append(out, map[string]string{"name": n, "host": ho.Name})
		}
	}
	wcs, _ := h.db.ListWildcardCerts()
	for _, wc := range wcs {
		if n := "*." + strings.ToLower(wc.Domain); !seen[n] {
			seen[n] = true
			out = append(out, map[string]string{"name": n, "host": "Wildcard certificate"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"] < out[j]["name"] })
	return out
}

func (h *Handler) ddnsTunnelState() map[string]bool {
	tun := ddnsTunnel{h.tunnel}
	connected := h.tunnel != nil && h.tunnel.Status().State == tunnel.StateConnected
	return map[string]bool{"enabled": tun.Enabled(), "connected": connected}
}

func (h *Handler) handleSaveDDNSSettings(w http.ResponseWriter, r *http.Request) {
	var st models.DDNSSettings
	if err := decodeJSON(r, &st); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	switch {
	case st.IntervalSeconds != 0 && (st.IntervalSeconds < 60 || st.IntervalSeconds > 86400):
		middleware.ErrorResponse(w, http.StatusBadRequest, "check interval must be 0 (off) or 1 minute to 1 day")
	case st.DriftHours < 0 || st.DriftHours > 24*30:
		middleware.ErrorResponse(w, http.StatusBadRequest, "re-send interval must be 0 to 720 hours")
	case st.HistoryDays < 1 || st.HistoryDays > 3650:
		middleware.ErrorResponse(w, http.StatusBadRequest, "history must be kept 1 to 3650 days")
	default:
		if err := h.db.SaveDDNSSettings(st); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.auditLog(r, "ddns", "Dynamic DNS settings saved")
		middleware.JSONResponse(w, http.StatusOK, st)
	}
}

// readDDNSLookup decodes a lookup and puts stored header values back where the mask was sent.
func (h *Handler) readDDNSLookup(r *http.Request, id string) (models.DDNSLookup, error) {
	var l models.DDNSLookup
	if err := decodeJSON(r, &l); err != nil {
		return l, fmt.Errorf("invalid JSON")
	}
	if id != "" {
		l.ID = id
	}
	var stored models.DDNSLookup
	if l.ID != "" {
		stored, _ = h.db.GetDDNSLookup(l.ID)
	}
	for k, v := range l.Headers {
		if v == secretMask {
			l.Headers[k] = stored.Headers[k]
		}
	}
	return l, ddns.ValidateLookup(&l)
}

func (h *Handler) handleSaveDDNSLookup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id != "" {
		if _, err := h.db.GetDDNSLookup(id); err != nil {
			middleware.ErrorResponse(w, http.StatusNotFound, "IP lookup not found")
			return
		}
	}
	l, err := h.readDDNSLookup(r, id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := h.db.SaveDDNSLookup(l)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "ddns", "IP lookup saved: "+saved.Name)
	middleware.JSONResponse(w, http.StatusOK, maskDDNSLookup(saved))
}

func (h *Handler) handleDeleteDDNSLookup(w http.ResponseWriter, r *http.Request) {
	l, err := h.db.GetDDNSLookup(r.PathValue("id"))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "IP lookup not found")
		return
	}
	if err := h.db.DeleteDDNSLookup(l.ID); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "ddns", "IP lookup deleted: "+l.Name)
	middleware.JSONResponse(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *Handler) handleOrderDDNSLookups(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.IDs) == 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "ids are required")
		return
	}
	if err := h.db.MoveDDNSLookups(req.IDs); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleTestDDNSLookup runs a lookup as given (unsaved edits included) and shows the raw answer.
func (h *Handler) handleTestDDNSLookup(w http.ResponseWriter, r *http.Request) {
	l, err := h.readDDNSLookup(r, "")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	ans, err := ddns.Lookup(r.Context(), l, ddnsTunnel{h.tunnel})
	res := map[string]any{"ip": ans.IP, "raw": ans.Raw, "source": ans.Source}
	if err != nil {
		res["error"] = err.Error()
	}
	middleware.JSONResponse(w, http.StatusOK, res)
}

// readDDNSUpdater decodes an updater and puts stored secrets back where the mask was sent
// (same method and provider only).
func (h *Handler) readDDNSUpdater(r *http.Request, id string) (models.DDNSUpdater, error) {
	var u models.DDNSUpdater
	if err := decodeJSON(r, &u); err != nil {
		return u, fmt.Errorf("invalid JSON")
	}
	if id != "" {
		u.ID = id
	}
	if u.Config == nil {
		u.Config = map[string]string{}
	}
	var stored models.DDNSUpdater
	if u.ID != "" {
		stored, _ = h.db.GetDDNSUpdater(u.ID)
	}
	for k, v := range u.Config {
		if v == secretMask {
			if stored.Method == u.Method && stored.Provider == u.Provider {
				u.Config[k] = stored.Config[k]
			} else {
				u.Config[k] = ""
			}
		}
	}
	if u.LookupID != "" {
		if _, err := h.db.GetDDNSLookup(u.LookupID); err != nil {
			return u, fmt.Errorf("the IP lookup picked does not exist")
		}
	}
	u.Notes = strings.TrimSpace(u.Notes)
	return u, ddns.ValidateUpdater(&u, func(pid int64) (string, bool) {
		p, err := h.db.GetDNSProviderConfig(pid)
		if err != nil || p == nil {
			return "", false
		}
		return p.Provider, true
	})
}

func (h *Handler) handleSaveDDNSUpdater(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id != "" {
		if _, err := h.db.GetDDNSUpdater(id); err != nil {
			middleware.ErrorResponse(w, http.StatusNotFound, "DDNS updater not found")
			return
		}
	}
	u, err := h.readDDNSUpdater(r, id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := h.db.SaveDDNSUpdater(u)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "ddns", "DDNS updater saved: "+saved.Name)
	middleware.JSONResponse(w, http.StatusOK, maskDDNSUpdater(saved))
}

func (h *Handler) handleDeleteDDNSUpdater(w http.ResponseWriter, r *http.Request) {
	u, err := h.db.GetDDNSUpdater(r.PathValue("id"))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "DDNS updater not found")
		return
	}
	if err := h.db.DeleteDDNSUpdater(u.ID); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "ddns", "DDNS updater deleted: "+u.Name)
	middleware.JSONResponse(w, http.StatusOK, map[string]bool{"deleted": true})
}

// handlePreviewDDNSUpdater checks an updater as given and lists the records it would set.
func (h *Handler) handlePreviewDDNSUpdater(w http.ResponseWriter, r *http.Request) {
	u, err := h.readDDNSUpdater(r, "")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, _, err := h.ddns.Credentials(u); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"records": ddns.Records(u, h.db.CurrentDDNSIP(4), h.db.CurrentDDNSIP(6))})
}

func (h *Handler) handleDDNSCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	ip4, ip6, errs := h.ddns.Check(ctx)
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"ipv4": ip4, "ipv6": ip6, "errors": errs})
}

// handleDDNSUpdate checks the IP and sends every record again: {id} for one updater.
func (h *Handler) handleDDNSUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	_ = decodeJSON(r, &req)
	if req.ID != "" {
		if _, err := h.db.GetDDNSUpdater(req.ID); err != nil {
			middleware.ErrorResponse(w, http.StatusNotFound, "DDNS updater not found")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	res := h.ddns.Cycle(ctx, true, req.ID)
	h.auditLog(r, "ddns", "DDNS update started by hand")
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"results": res})
}
