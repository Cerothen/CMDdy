package handlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/localdns"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
)

// setupLocalDNS creates the Local DNS sync engine; failed syncs are notified.
func (h *Handler) setupLocalDNS() {
	h.localdns = localdns.New(h.db)
	h.localdns.OnResult = func(res localdns.Result) {
		key := models.NotifyLocalDNS + ":" + res.ServerID
		if res.Error == "" {
			h.notifier.Forget(key)
			return
		}
		h.notifier.Notify(notify.Event{Kind: models.NotifyLocalDNS, Key: key,
			Title: "Local DNS sync failed: " + res.Server, Message: res.Error})
	}
}

// maskLocalDNS replaces secret provider fields with the mask.
func maskLocalDNS(s models.LocalDNSServer) models.LocalDNSServer {
	cfg := make(map[string]string, len(s.Config))
	for k, v := range s.Config {
		cfg[k] = v
	}
	if p := localdns.ProviderByKey(s.Provider); p != nil {
		for _, f := range p.Fields {
			if f.Type == "password" && cfg[f.Key] != "" {
				cfg[f.Key] = secretMask
			}
		}
	}
	s.Config = cfg
	return s
}

// readLocalDNSServer decodes a server, puts stored secrets back where the mask was
// sent (same provider only) and validates it.
func (h *Handler) readLocalDNSServer(r *http.Request, id string) (models.LocalDNSServer, error) {
	var s models.LocalDNSServer
	if err := decodeJSON(r, &s); err != nil {
		return s, fmt.Errorf("invalid JSON")
	}
	if id != "" {
		s.ID = id
	}
	if s.Config == nil {
		s.Config = map[string]string{}
	}
	var stored models.LocalDNSServer
	if s.ID != "" {
		stored, _ = h.db.GetLocalDNSServer(s.ID)
	}
	for k, v := range s.Config {
		if v == secretMask {
			if stored.Provider == s.Provider {
				s.Config[k] = stored.Config[k]
			} else {
				s.Config[k] = ""
			}
		}
	}
	s.Name = strings.TrimSpace(s.Name)
	s.Notes = strings.TrimSpace(s.Notes)
	if len(s.Name) > 100 || len(s.Notes) > 4000 {
		return s, fmt.Errorf("name or notes too long")
	}
	if s.HostMode == "" {
		s.HostMode = models.LocalDNSExclude
	}
	for i, n := range s.Wildcards {
		w, ok := localdns.CleanWildcard(n)
		if !ok {
			return s, fmt.Errorf("%q is not a wildcard name like *.example.com", n)
		}
		s.Wildcards[i] = w
	}
	switch {
	case s.HostMode != models.LocalDNSInclude && s.HostMode != models.LocalDNSExclude:
		return s, fmt.Errorf("host selection must be include or exclude")
	case s.IntervalSeconds != 0 && (s.IntervalSeconds < 60 || s.IntervalSeconds > 7*86400):
		return s, fmt.Errorf("sync interval must be 0 (off) or 1 minute to 7 days")
	}
	return s, localdns.Validate(&s)
}

func (h *Handler) handleGetLocalDNS(w http.ResponseWriter, r *http.Request) {
	st, err := h.db.LocalDNSSettings()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	servers, err := h.db.ListLocalDNSServers()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range servers {
		servers[i] = maskLocalDNS(servers[i])
	}
	records, _ := h.db.LocalDNSRecords("")
	type preview struct {
		Hostnames []string `json:"hostnames"`
		Skipped   []string `json:"skipped"`
	}
	previews := map[string]preview{}
	for _, s := range servers {
		names, skipped, _, _ := h.localdns.Preview(s)
		previews[s.ID] = preview{names, skipped}
	}
	hosts, _ := h.db.ListHosts()
	certs, _ := h.db.ListWildcardCerts()
	type hostItem struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Hostnames string `json:"hostnames"`
	}
	hl := []hostItem{}
	for _, ho := range hosts {
		if ho.Type != "l4" {
			hl = append(hl, hostItem{ho.ID, ho.Name, ho.Hostnames})
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{
		"settings": st, "servers": servers, "providers": localdns.Providers(), "records": records,
		"results": h.localdns.Results(), "previews": previews, "hosts": hl, "wildcards": localdns.Wildcards(hosts, certs),
		"detected": map[string]any{"ipv4": localdns.DetectIPv4(), "container": localdns.InContainer()},
	})
}

func (h *Handler) handleSaveLocalDNSSettings(w http.ResponseWriter, r *http.Request) {
	var st models.LocalDNSSettings
	if err := decodeJSON(r, &st); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st.IPv4, st.IPv6 = strings.TrimSpace(st.IPv4), strings.TrimSpace(st.IPv6)
	switch {
	case st.IPMode != models.LocalDNSIPAuto && st.IPMode != models.LocalDNSIPManual:
		middleware.ErrorResponse(w, http.StatusBadRequest, "IP mode must be auto or manual")
	case st.IPv4 != "" && localdns.RecordType(st.IPv4) != "A":
		middleware.ErrorResponse(w, http.StatusBadRequest, "IPv4 address is not valid")
	case st.IPv6 != "" && localdns.RecordType(st.IPv6) != "AAAA":
		middleware.ErrorResponse(w, http.StatusBadRequest, "IPv6 address is not valid")
	case st.IPMode == models.LocalDNSIPManual && st.IPv4 == "" && st.IPv6 == "":
		middleware.ErrorResponse(w, http.StatusBadRequest, "enter an IPv4 or IPv6 address, or use the detected one")
	default:
		if err := h.db.SaveLocalDNSSettings(st); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.auditLog(r, "local_dns", "Local DNS LAN address saved")
		saved, _ := h.db.LocalDNSSettings()
		middleware.JSONResponse(w, http.StatusOK, saved)
	}
}

func (h *Handler) handleSaveLocalDNSServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id != "" {
		if _, err := h.db.GetLocalDNSServer(id); err != nil {
			middleware.ErrorResponse(w, http.StatusNotFound, "local DNS server not found")
			return
		}
	}
	s, err := h.readLocalDNSServer(r, id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := h.db.SaveLocalDNSServer(s)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	verb := "saved"
	if id == "" {
		verb = "added"
	}
	h.auditLog(r, "local_dns", "Local DNS server "+verb+": "+saved.Name)
	middleware.JSONResponse(w, http.StatusOK, maskLocalDNS(saved))
}

// handleDeleteLocalDNSServer deletes a server; ?purge=1 first removes the records CMDdy created on it.
func (h *Handler) handleDeleteLocalDNSServer(w http.ResponseWriter, r *http.Request) {
	s, err := h.db.GetLocalDNSServer(r.PathValue("id"))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "local DNS server not found")
		return
	}
	if r.URL.Query().Get("purge") == "1" {
		if err := h.localdns.Purge(r.Context(), s); err != nil {
			middleware.ErrorResponse(w, http.StatusBadGateway, "could not remove CMDdy's records: "+err.Error())
			return
		}
	}
	if err := h.db.DeleteLocalDNSServer(s.ID); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "local_dns", "Local DNS server deleted: "+s.Name)
	middleware.JSONResponse(w, http.StatusOK, map[string]bool{"deleted": true})
}

// handleTestLocalDNS signs in to a server as given (unsaved edits included) and lists its records.
func (h *Handler) handleTestLocalDNS(w http.ResponseWriter, r *http.Request) {
	s, err := h.readLocalDNSServer(r, "")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	cl, err := localdns.NewClient(s)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	defer cl.Close(ctx)
	names, _, _, _ := h.localdns.Preview(s)
	recs, err := cl.List(ctx, names)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]int{"records": len(recs)})
}

// handleLocalDNSSync syncs now: {id} for one server, else every enabled one.
func (h *Handler) handleLocalDNSSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	_ = decodeJSON(r, &req)
	var out []localdns.Result
	if req.ID != "" {
		s, err := h.db.GetLocalDNSServer(req.ID)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusNotFound, "local DNS server not found")
			return
		}
		out = []localdns.Result{h.localdns.Sync(r.Context(), s)}
	} else {
		out = h.localdns.SyncAll(r.Context())
	}
	h.auditLog(r, "local_dns", "Local DNS sync started by hand")
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"results": out})
}
